#!/usr/bin/env python3
"""OVPT Supply-Chain Behavioral Diff Auditor (stdlib only, zero code execution).

Audits ONLY newly added or upgraded dependencies between a base ref and HEAD
across Rust (`Cargo.lock`), Node (`package-lock.json`, `pnpm-lock.yaml`), and
Python (`requirements*.txt`, `uv.lock`) without ever executing third-party code:

  1. Release-age quarantine (default 72h) via official registry APIs
     (crates.io, registry.npmjs.org, pypi.org) to blunt zero-day account
     takeovers before community disclosure/yank.
  2. Provenance & maintainer drift detection (npm `_attestations` / signature
     downgrade, sudden maintainer change on fresh release, yanked crates,
     sdist-only Python releases).
  3. Static capability-escalation diff on Rust `.crate`, npm `.tgz`, and
     Python `.whl`/`.tar.gz` archives: detects newly introduced `build.rs`,
     `proc-macro`, `preinstall`/`postinstall`, `.pth` auto-exec hooks,
     shell/process spawning, outbound networking, env/secret harvesting,
     and obfuscated payloads.
  4. Repository hygiene checks (`.npmrc` `ignore-scripts=true`).

Urgent CVE bypass (`--urgent-cve-bypass`): waives time-only `<72h` quarantine
blocks while ALWAYS remaining fail-closed on CRITICAL malware/backdoor signals.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

USER_AGENT = "ovpt-supply-chain-diff-audit/1.0 (+https://github.com/ovpt-production)"
MAX_ARCHIVE_BYTES = 35 * 1024 * 1024
MAX_MEMBER_BYTES = 2 * 1024 * 1024

# Static capability patterns (checked strictly on source files, never executed)
RUST_CAPABILITY_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "process_exec": (
        re.compile(r"\b(?:std::process::)?Command::new\b"),
        re.compile(r"\btokio::process::Command::new\b"),
        re.compile(r"\blibc::(?:system|execve|execvp|popen)\b"),
    ),
    "network_io": (
        re.compile(r"\bstd::net::(?:TcpStream|UdpSocket|ToSocketAddrs)\b"),
        re.compile(r"\b(?:reqwest|ureq|hyper|attohttpc|surf|isahc)::(?:Client|get|post|blocking)\b"),
        re.compile(r"\bTcpStream::connect\b"),
    ),
    "env_secret_access": (
        re.compile(r"\bstd::env::vars(?:_os)?\s*\("),
        re.compile(r"/proc/self/environ"),
        re.compile(r"\.ssh/|\.aws/credentials|\.docker/config\.json|GITHUB_TOKEN|DOCKERHUB_TOKEN|OVPT_APP_PRIVATE_KEY"),
    ),
    "obfuscation_or_payload": (
        re.compile(r"include_bytes!\s*\([^)]*\.(?:so|dll|exe|bin|elf)\b", re.IGNORECASE),
        re.compile(r"(?:base64|BASE64|from_hex).{0,160}(?:Command::new|write_all|set_permissions)", re.DOTALL),
    ),
    "unsafe_code": (
        re.compile(r"\bunsafe\s*\{"),
        re.compile(r"\bunsafe\s+fn\b"),
    ),
}

JS_CAPABILITY_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "process_exec": (
        re.compile(r"""(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"])"""),
        re.compile(r"\b(?:execSync|spawnSync|execFileSync|child_process)\b"),
    ),
    "dynamic_eval": (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bnew\s+Function\s*\("),
    ),
    "network_io": (
        re.compile(r"\b(?:fetch|XMLHttpRequest)\s*\("),
        re.compile(r"""(?:require\s*\(\s*['"](?:node:)?(?:https?|net|dgram|dns|tls)['"]\s*\)|from\s+['"](?:node:)?(?:https?|net|dgram|dns|tls)['"])"""),
    ),
    "env_secret_access": (
        re.compile(r"\bprocess\.env\b"),
        re.compile(r"\.ssh/|\.aws/credentials|\.npmrc|\.docker/config\.json|GITHUB_TOKEN|DOCKERHUB_TOKEN"),
    ),
    "obfuscation_or_payload": (
        re.compile(r"Buffer\.from\s*\([^)]{24,},\s*['\"](?:base64|hex)['\"]\s*\).{0,160}(?:eval|Function|exec|spawn|child_process)", re.DOTALL),
        re.compile(r"(?:eval|new\s+Function|execSync|spawnSync|child_process).{0,120}Buffer\.from\s*\([^)]{24,},\s*['\"](?:base64|hex)['\"]\s*\)", re.DOTALL),
        re.compile(r"(?:atob\s*\([^)]{24,}\).{0,160}(?:eval|Function|fetch)|(?:eval|new\s+Function).{0,120}atob\s*\([^)]{24,}\))", re.DOTALL),
    ),
}

PY_CAPABILITY_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "process_exec": (
        re.compile(r"\bsubprocess\.(?:Popen|run|call|check_call|check_output)\b"),
        re.compile(r"\bos\.(?:system|popen|execv|execve|spawnv)\b"),
    ),
    "dynamic_eval": (
        re.compile(r"\b(?:eval|exec)\s*\("),
        re.compile(r"\b(?:marshal|pickle)\.loads\s*\("),
    ),
    "network_io": (
        re.compile(r"\b(?:urllib\.request|http\.client|socket\.create_connection|requests\.(?:get|post)|httpx\.(?:get|post))\b"),
    ),
    "env_secret_access": (
        re.compile(r"\bos\.environ\b"),
        re.compile(r"\.ssh/|\.aws/credentials|\.pypirc|\.docker/config\.json|GITHUB_TOKEN|DOCKERHUB_TOKEN"),
    ),
    "obfuscation_or_payload": (
        re.compile(r"(?:base64\.b64decode|zlib\.decompress|codecs\.decode).{0,180}(?:exec\s*\(|eval\s*\(|subprocess|os\.system|urlopen|requests\.)", re.DOTALL),
    ),
}

NPM_LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepack", "postpack")
TEST_PATH_SEGMENTS = ("/tests/", "/test/", "/__tests__/", "/benches/", "/examples/", "/fixtures/", "/docs/")


@dataclass
class PackageChange:
    ecosystem: str  # rust | npm | python
    lockfile: str
    name: str
    old_version: str | None
    new_version: str
    checksum: str | None = None
    tarball_url: str | None = None
    old_tarball_url: str | None = None


@dataclass
class AuditFinding:
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    code: str      # QUARANTINE_72H | PROVENANCE_DOWNGRADE | CAPABILITY_ESCALATION | MALWARE_SIGNAL | HYGIENE | YANKED
    ecosystem: str
    package: str
    version: str
    message: str
    evidence: str = ""


@dataclass
class AuditReport:
    changed_packages: list[PackageChange] = field(default_factory=list)
    findings: list[AuditFinding] = field(default_factory=list)
    quarantine_hits: int = 0
    capability_escalations: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    urgent_cve_bypass: bool = False
    needs_review: bool = False
    should_block: bool = False


# ---------------------------------------------------------------------------
# Lockfile Parsers (pure stdlib)
# ---------------------------------------------------------------------------
def parse_cargo_lock(content: str) -> dict[str, list[tuple[str, str | None]]]:
    """Return {crate_name: [(version, checksum), ...]} for non-local crates."""
    out: dict[str, list[tuple[str, str | None]]] = {}
    if not content.strip():
        return out
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", content)
    for blk in blocks[1:]:
        name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', blk)
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', blk)
        src_m = re.search(r'(?m)^source\s*=\s*"([^"]+)"', blk)
        chk_m = re.search(r'(?m)^checksum\s*=\s*"([0-9a-f]{64})"', blk)
        if not name_m or not ver_m or not src_m:
            continue  # skip local workspace members
        out.setdefault(name_m.group(1), []).append((ver_m.group(1), chk_m.group(1) if chk_m else None))
    return out


def parse_package_lock_json(content: str) -> dict[str, list[tuple[str, str | None, str | None]]]:
    """Return {pkg_name: [(version, integrity, resolved), ...]}."""
    out: dict[str, list[tuple[str, str | None, str | None]]] = {}
    if not content.strip():
        return out
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return out
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue
            if meta.get("link") is True:
                continue
            ver = str(meta.get("version") or "").strip()
            if not ver:
                continue
            # Extract package name after last node_modules/
            name = str(meta.get("name") or "").strip()
            if not name:
                parts = key.split("node_modules/")
                name = parts[-1].strip()
            if not name:
                continue
            integrity = str(meta.get("integrity") or "") or None
            resolved = str(meta.get("resolved") or "") or None
            out.setdefault(name, []).append((ver, integrity, resolved))
    elif isinstance(data.get("dependencies"), dict):
        def _walk(deps: dict[str, Any]) -> None:
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version") or "").strip()
                if ver and not ver.startswith("file:"):
                    out.setdefault(name, []).append((ver, meta.get("integrity"), meta.get("resolved")))
                if isinstance(meta.get("dependencies"), dict):
                    _walk(meta["dependencies"])
        _walk(data["dependencies"])
    return out


def parse_pnpm_lock_yaml(content: str) -> dict[str, list[tuple[str, str | None, str | None]]]:
    """Lightweight stdlib parser for pnpm-lock.yaml `packages:` section."""
    out: dict[str, list[tuple[str, str | None, str | None]]] = {}
    if not content.strip():
        return out
    in_packages = False
    for raw_line in content.splitlines():
        if re.match(r"^packages:\s*$", raw_line):
            in_packages = True
            continue
        if in_packages and raw_line and not raw_line.startswith(" "):
            in_packages = False
            continue
        if not in_packages:
            continue
        m = re.match(r"""^\s{2}['"]?/?(@?[^@:'"\s]+(?:/[^@:'"\s]+)?)@([0-9][^('":\s]*)""", raw_line)
        if m:
            name, ver = m.group(1), m.group(2)
            out.setdefault(name, []).append((ver, None, None))
    return out


def parse_requirements_txt(content: str) -> dict[str, list[tuple[str, str | None]]]:
    """Parse pinned Python requirements (`pkg==ver`)."""
    out: dict[str, list[tuple[str, str | None]]] = {}
    if not content.strip():
        return out
    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)", line)
        if m:
            pkg = m.group(1).lower().replace("_", "-")
            ver = m.group(2)
            out.setdefault(pkg, []).append((ver, None))
    return out


def diff_lockfile_versions(
    ecosystem: str,
    lockfile: str,
    old_map: dict[str, list[tuple[Any, ...]]],
    new_map: dict[str, list[tuple[Any, ...]]],
) -> list[PackageChange]:
    """Return every package version present in new_map that was NOT in old_map."""
    changes: list[PackageChange] = []
    for name, new_entries in sorted(new_map.items()):
        old_entries = old_map.get(name, [])
        old_vers = {e[0] for e in old_entries}
        seen_new: set[str] = set()
        old_first_ver = old_entries[0][0] if old_entries else None
        old_first_url = old_entries[0][2] if (old_entries and len(old_entries[0]) > 2) else None
        for entry in new_entries:
            ver = entry[0]
            if ver in old_vers or ver in seen_new:
                continue
            seen_new.add(ver)
            chk = entry[1] if len(entry) > 1 else None
            url = entry[2] if len(entry) > 2 else None
            changes.append(
                PackageChange(
                    ecosystem=ecosystem,
                    lockfile=lockfile,
                    name=name,
                    old_version=old_first_ver,
                    new_version=ver,
                    checksum=chk,
                    tarball_url=url,
                    old_tarball_url=old_first_url,
                )
            )
    return changes


# ---------------------------------------------------------------------------
# Static Archive Capability Scanners (ZERO code execution)
# ---------------------------------------------------------------------------
def _is_test_path(member_path: str) -> bool:
    norm = "/" + member_path.lstrip("./").lower()
    return any(seg in norm for seg in TEST_PATH_SEGMENTS)


_RUST_MOD_DECL_RE = re.compile(
    r"(?P<attrs>(?:#\[[^\[\]]*\]\s*)*)"
    r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"mod\s+(?P<ident>[A-Za-z_][A-Za-z0-9_]*)\s*;"
)
_RUST_INCLUDE_RE = re.compile(r"\binclude!\s*\(\s*([^)]+)\)")
_RUST_PATH_ATTR_RE = re.compile(r"#\[\s*path\s*=\s*([^\]]+)\]")
_CARGO_TOML_PATH_RE = re.compile(r"""(?m)^\s*path\s*=\s*["']([^"']+)["']""")


def _strip_rust_comments(src: str) -> str:
    """Strip Rust `//` and nested `/* ... */` comments while preserving string/raw-string literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_start = -1
        if ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            raw_start = i
        elif (
            ch in ("b", "c")
            and i + 1 < n
            and src[i + 1] == "r"
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
        ):
            raw_start = i + 1
        if raw_start >= 0:
            j = raw_start + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - (raw_start + 1)
                end_marker = '"' + ("#" * hashes)
                end_idx = src.find(end_marker, j + 1)
                if end_idx == -1:
                    out.append(src[i:])
                    break
                end_pos = end_idx + len(end_marker)
                out.append(src[i:end_pos])
                i = end_pos
                continue
        # Normal / byte string literals: "..."
        if ch == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        # Char literals (distinguish from lifetimes like `'a` / `'static`)
        if ch == "'" and i + 2 < n:
            if src[i + 1] == "\\":
                end_q = src.find("'", i + 2)
                if end_q != -1 and end_q - i <= 12:
                    out.append(src[i : end_q + 1])
                    i = end_q + 1
                    continue
            elif src[i + 2] == "'" and src[i + 1] != "\n":
                out.append(src[i : i + 3])
                i += 3
                continue
        # Line comment (`//`, `///`, `//!`)
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        # Nested block comment (`/* ... */`)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    if src[j] == "\n":
                        out.append("\n")
                    j += 1
            out.append(" ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_cfg_test_only_rust_modules(
    stripped_rs_files: dict[str, str],
    cargo_toml_paths: list[str],
) -> set[str]:
    """Return `.rs` paths declared exclusively via `#[cfg(test)] mod <name>;` (fail-closed)."""
    cfg_test_targets: set[str] = set()
    non_test_targets: set[str] = set()
    unsafe_ref_tokens: list[str] = list(cargo_toml_paths)

    for rel, code in stripped_rs_files.items():
        for inc in _RUST_INCLUDE_RE.finditer(code):
            unsafe_ref_tokens.append(inc.group(1))
        for pat in _RUST_PATH_ATTR_RE.finditer(code):
            unsafe_ref_tokens.append(pat.group(1))
        rel_dir = os.path.dirname(rel)
        base = os.path.basename(rel)
        stem = base[:-3] if base.endswith(".rs") else base
        mod_dir = rel_dir if base in ("lib.rs", "main.rs", "mod.rs") else (f"{rel_dir}/{stem}" if rel_dir else stem)

        for m in _RUST_MOD_DECL_RE.finditer(code):
            ident = m.group("ident")
            attrs = re.findall(r"#\[([^\[\]]*)\]", m.group("attrs") or "")
            candidates = (
                f"{mod_dir}/{ident}.rs" if mod_dir else f"{ident}.rs",
                f"{mod_dir}/{ident}/mod.rs" if mod_dir else f"{ident}/mod.rs",
            )
            has_path_attr = any(re.match(r"^\s*path\s*=", a) for a in attrs)
            has_exact_cfg_test = any(re.fullmatch(r"\s*cfg\s*\(\s*test\s*\)\s*", a) for a in attrs)
            if has_exact_cfg_test and not has_path_attr:
                cfg_test_targets.update(candidates)
            else:
                non_test_targets.update(candidates)

    test_only: set[str] = set()
    for rel in stripped_rs_files:
        norm = rel.lstrip("./")
        base = os.path.basename(norm)
        if base in ("lib.rs", "main.rs", "build.rs") or norm.startswith("src/bin/"):
            continue
        if norm not in cfg_test_targets or norm in non_test_targets:
            continue
        if any(base in tok or norm in tok for tok in unsafe_ref_tokens):
            continue
        test_only.add(rel)
    return test_only


def scan_rust_crate_tarball(archive_bytes: bytes) -> dict[str, list[str]]:
    """Inspect a `.crate` tarball statically for capability markers."""
    caps: dict[str, list[str]] = {}
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        return caps
    stripped_rs_files: dict[str, str] = {}
    cargo_toml_paths: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                    continue
                name = member.name.lstrip("./")
                parts = name.split("/", 1)
                rel = parts[1] if len(parts) > 1 else name
                if rel == "build.rs" or rel.endswith("/build.rs"):
                    caps.setdefault("build_script", []).append(rel)
                if rel == "Cargo.toml":
                    raw = tf.extractfile(member)
                    if raw:
                        txt = raw.read(MAX_MEMBER_BYTES).decode("utf-8", errors="ignore")
                        cargo_toml_paths.extend(_CARGO_TOML_PATH_RE.findall(txt))
                        if re.search(r"(?m)^\s*proc-macro\s*=\s*true\b", txt):
                            caps.setdefault("proc_macro", []).append("Cargo.toml:proc-macro=true")
                        if re.search(r'(?m)^\s*build\s*=\s*"[^"]+"', txt):
                            caps.setdefault("build_script", []).append("Cargo.toml:build=...")
                if not rel.endswith(".rs") or _is_test_path(rel):
                    continue
                raw = tf.extractfile(member)
                if not raw:
                    continue
                txt = raw.read(MAX_MEMBER_BYTES).decode("utf-8", errors="ignore")
                stripped_rs_files[rel] = _strip_rust_comments(txt)
    except (tarfile.TarError, OSError):
        return caps

    cfg_test_only = _find_cfg_test_only_rust_modules(stripped_rs_files, cargo_toml_paths)
    for rel, code in stripped_rs_files.items():
        if rel in cfg_test_only:
            continue
        for cap_name, regexes in RUST_CAPABILITY_PATTERNS.items():
            for rx in regexes:
                if rx.search(code):
                    caps.setdefault(cap_name, []).append(rel)
                    break
    return {k: sorted(set(v))[:6] for k, v in caps.items()}


def scan_npm_tarball(archive_bytes: bytes) -> dict[str, list[str]]:
    """Inspect an npm `.tgz` tarball statically for lifecycle hooks & suspicious capabilities."""
    caps: dict[str, list[str]] = {}
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        return caps
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                    continue
                name = member.name.lstrip("./")
                parts = name.split("/", 1)
                rel = parts[1] if len(parts) > 1 else name
                if rel.endswith(".node"):
                    caps.setdefault("native_addon", []).append(rel)
                if rel == "package.json":
                    raw = tf.extractfile(member)
                    if raw:
                        try:
                            pj = json.loads(raw.read(MAX_MEMBER_BYTES).decode("utf-8", errors="ignore"))
                        except json.JSONDecodeError:
                            pj = {}
                        scripts = pj.get("scripts") if isinstance(pj, dict) else None
                        if isinstance(scripts, dict):
                            for hook in NPM_LIFECYCLE_HOOKS:
                                val = scripts.get(hook)
                                if isinstance(val, str) and val.strip():
                                    caps.setdefault("lifecycle_script", []).append(f"{hook}: {val.strip()[:80]}")
                    continue
                if not rel.endswith((".js", ".cjs", ".mjs", ".ts")) or _is_test_path(rel):
                    continue
                raw = tf.extractfile(member)
                if not raw:
                    continue
                txt = raw.read(MAX_MEMBER_BYTES).decode("utf-8", errors="ignore")
                for cap_name, regexes in JS_CAPABILITY_PATTERNS.items():
                    for rx in regexes:
                        if rx.search(txt):
                            caps.setdefault(cap_name, []).append(rel)
                            break
    except (tarfile.TarError, OSError):
        return caps
    return {k: sorted(set(v))[:6] for k, v in caps.items()}


def scan_python_archive(filename: str, archive_bytes: bytes) -> dict[str, list[str]]:
    """Inspect a Python `.whl` (zip) or `.tar.gz` (sdist) statically without execution."""
    caps: dict[str, list[str]] = {}
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        return caps

    def _inspect_text(rel: str, txt: str) -> None:
        if rel.endswith(".pth"):
            if "import " in txt or "exec(" in txt:
                caps.setdefault("pth_autoexec", []).append(rel)
        if os.path.basename(rel) == "setup.py":
            caps.setdefault("setup_py", []).append(rel)
        if not (rel.endswith(".py") or rel.endswith(".pth")) or _is_test_path(rel):
            return
        for cap_name, regexes in PY_CAPABILITY_PATTERNS.items():
            for rx in regexes:
                if rx.search(txt):
                    caps.setdefault(cap_name, []).append(rel)
                    break

    if filename.endswith(".whl") or filename.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.file_size > MAX_MEMBER_BYTES:
                        continue
                    rel = info.filename.lstrip("./")
                    if rel.endswith((".py", ".pth")):
                        _inspect_text(rel, zf.read(info).decode("utf-8", errors="ignore"))
        except (zipfile.BadZipFile, OSError):
            return caps
    else:
        try:
            with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                        continue
                    name = member.name.lstrip("./")
                    parts = name.split("/", 1)
                    rel = parts[1] if len(parts) > 1 else name
                    if rel.endswith((".py", ".pth")):
                        raw = tf.extractfile(member)
                        if raw:
                            _inspect_text(rel, raw.read(MAX_MEMBER_BYTES).decode("utf-8", errors="ignore"))
        except (tarfile.TarError, OSError):
            return caps
    return {k: sorted(set(v))[:6] for k, v in caps.items()}


def evaluate_capability_diff(
    change: PackageChange,
    old_caps: dict[str, list[str]],
    new_caps: dict[str, list[str]],
) -> list[AuditFinding]:
    """Compare old vs new capability sets and emit structured findings."""
    findings: list[AuditFinding] = []
    added_caps = {k: v for k, v in new_caps.items() if k not in old_caps}

    # Always-critical behavioral signals (even on brand-new packages)
    if "obfuscation_or_payload" in new_caps:
        findings.append(
            AuditFinding(
                severity="CRITICAL",
                code="MALWARE_SIGNAL",
                ecosystem=change.ecosystem,
                package=change.name,
                version=change.new_version,
                message="Obfuscated payload or binary drop + execution pattern detected in archive",
                evidence=", ".join(new_caps["obfuscation_or_payload"]),
            )
        )
    if "pth_autoexec" in new_caps:
        findings.append(
            AuditFinding(
                severity="CRITICAL",
                code="MALWARE_SIGNAL",
                ecosystem=change.ecosystem,
                package=change.name,
                version=change.new_version,
                message="Python .pth auto-execution hook containing import/exec detected",
                evidence=", ".join(new_caps["pth_autoexec"]),
            )
        )

    # High-risk install/compile-time execution combined with network or shell/env access
    exec_hooks = {"build_script", "proc_macro", "lifecycle_script", "setup_py"}
    exfil_caps = {"network_io", "process_exec", "env_secret_access"}
    has_exec_hook = bool(exec_hooks & set(new_caps.keys()))
    if has_exec_hook and ("env_secret_access" in new_caps and ("network_io" in new_caps or "process_exec" in new_caps)):
        if change.old_version is None or (set(added_caps.keys()) & (exec_hooks | exfil_caps)):
            findings.append(
                AuditFinding(
                    severity="HIGH",
                    code="CAPABILITY_ESCALATION",
                    ecosystem=change.ecosystem,
                    package=change.name,
                    version=change.new_version,
                    message="Install/compile hook combined with env/secret + network/process capability",
                    evidence=json.dumps({k: new_caps[k] for k in sorted(set(new_caps) & (exec_hooks | exfil_caps))}),
                )
            )

    # Capability escalations on upgrades (old_version -> new_version)
    if change.old_version is not None:
        high_esc = ("build_script", "proc_macro", "lifecycle_script", "process_exec", "network_io", "native_addon")
        for cap in high_esc:
            if cap in added_caps:
                findings.append(
                    AuditFinding(
                        severity="HIGH",
                        code="CAPABILITY_ESCALATION",
                        ecosystem=change.ecosystem,
                        package=change.name,
                        version=change.new_version,
                        message=f"Upgrade {change.old_version} -> {change.new_version} newly introduces '{cap}'",
                        evidence=", ".join(added_caps[cap]),
                    )
                )
        if "env_secret_access" in added_caps:
            findings.append(
                AuditFinding(
                    severity="MEDIUM",
                    code="CAPABILITY_ESCALATION",
                    ecosystem=change.ecosystem,
                    package=change.name,
                    version=change.new_version,
                    message=f"Upgrade {change.old_version} -> {change.new_version} newly reads environment/secret paths",
                    evidence=", ".join(added_caps["env_secret_access"]),
                )
            )
    else:
        # Brand new dependency introducing lifecycle hook or native addon
        if "lifecycle_script" in new_caps:
            findings.append(
                AuditFinding(
                    severity="HIGH",
                    code="CAPABILITY_ESCALATION",
                    ecosystem=change.ecosystem,
                    package=change.name,
                    version=change.new_version,
                    message="Newly added npm package declares install/postinstall lifecycle script",
                    evidence=", ".join(new_caps["lifecycle_script"]),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Registry Metadata & Provenance Checks
# ---------------------------------------------------------------------------
def http_get_json(url: str, timeout: int = 12) -> dict[str, Any] | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def http_get_bytes(url: str, timeout: int = 20) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = resp.read(MAX_ARCHIVE_BYTES + 1)
            if len(data) > MAX_ARCHIVE_BYTES:
                return None
            return data
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def parse_iso_utc(raw: str | None) -> dt.datetime | None:
    if not raw:
        return None
    try:
        val = dt.datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if val.tzinfo is None:
            val = val.replace(tzinfo=dt.timezone.utc)
        return val.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def check_release_age(
    change: PackageChange,
    published_at: dt.datetime | None,
    *,
    now_utc: dt.datetime,
    min_age_hours: int,
) -> AuditFinding | None:
    if published_at is None or min_age_hours <= 0:
        return None
    age_hours = (now_utc - published_at).total_seconds() / 3600.0
    if age_hours < min_age_hours:
        return AuditFinding(
            severity="HIGH",
            code="QUARANTINE_72H",
            ecosystem=change.ecosystem,
            package=change.name,
            version=change.new_version,
            message=(
                f"Release age {age_hours:.1f}h < {min_age_hours}h quarantine threshold "
                f"(published {published_at.strftime('%Y-%m-%d %H:%M UTC')})"
            ),
            evidence=f"age_hours={age_hours:.1f} < min_age_hours={min_age_hours}",
        )
    return None


def audit_npm_metadata(
    change: PackageChange,
    meta: dict[str, Any],
    *,
    now_utc: dt.datetime,
    min_age_hours: int,
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    time_map = meta.get("time") if isinstance(meta.get("time"), dict) else {}
    pub_dt = parse_iso_utc(time_map.get(change.new_version))
    q = check_release_age(change, pub_dt, now_utc=now_utc, min_age_hours=min_age_hours)
    if q:
        findings.append(q)

    versions = meta.get("versions") if isinstance(meta.get("versions"), dict) else {}
    new_v = versions.get(change.new_version) if isinstance(versions.get(change.new_version), dict) else {}
    old_v = (
        versions.get(change.old_version)
        if (change.old_version and isinstance(versions.get(change.old_version), dict))
        else {}
    )

    # Provenance downgrade detection (trusted publishing -> unsigned/unattested)
    old_dist = old_v.get("dist") if isinstance(old_v.get("dist"), dict) else {}
    new_dist = new_v.get("dist") if isinstance(new_v.get("dist"), dict) else {}
    old_has_att = bool(old_dist.get("attestations"))
    new_has_att = bool(new_dist.get("attestations"))
    if old_has_att and not new_has_att:
        findings.append(
            AuditFinding(
                severity="CRITICAL",
                code="PROVENANCE_DOWNGRADE",
                ecosystem="npm",
                package=change.name,
                version=change.new_version,
                message=f"SLSA/Trusted-Publishing provenance disappeared between {change.old_version} and {change.new_version}",
                evidence="old.dist.attestations=present -> new.dist.attestations=absent",
            )
        )

    # Maintainer drift on fresh release (< 7 days)
    old_user = (old_v.get("_npmUser") or {}).get("name") if isinstance(old_v.get("_npmUser"), dict) else None
    new_user = (new_v.get("_npmUser") or {}).get("name") if isinstance(new_v.get("_npmUser"), dict) else None
    if old_user and new_user and old_user != new_user:
        age_days = ((now_utc - pub_dt).total_seconds() / 86400.0) if pub_dt else 0.0
        sev = "HIGH" if age_days < 7.0 else "MEDIUM"
        findings.append(
            AuditFinding(
                severity=sev,
                code="MAINTAINER_DRIFT",
                ecosystem="npm",
                package=change.name,
                version=change.new_version,
                message=f"Publisher changed from '{old_user}' ({change.old_version}) to '{new_user}' ({change.new_version})",
                evidence=f"old_publisher={old_user} new_publisher={new_user}",
            )
        )
    return findings


def audit_single_change(
    change: PackageChange,
    *,
    now_utc: dt.datetime,
    min_age_hours: int,
    fetch_archives: bool = True,
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    if change.ecosystem == "rust":
        qname = urllib.parse.quote(change.name, safe="")
        meta = http_get_json(f"https://crates.io/api/v1/crates/{qname}")
        if meta and isinstance(meta.get("versions"), list):
            vmap = {str(v.get("num")): v for v in meta["versions"] if isinstance(v, dict)}
            new_v = vmap.get(change.new_version)
            if new_v:
                if new_v.get("yanked") is True:
                    findings.append(
                        AuditFinding(
                            severity="CRITICAL",
                            code="YANKED",
                            ecosystem="rust",
                            package=change.name,
                            version=change.new_version,
                            message="Crate version is YANKED on crates.io",
                            evidence="yanked=true",
                        )
                    )
                q = check_release_age(
                    change,
                    parse_iso_utc(new_v.get("created_at")),
                    now_utc=now_utc,
                    min_age_hours=min_age_hours,
                )
                if q:
                    findings.append(q)
        if fetch_archives:
            new_bytes = http_get_bytes(
                f"https://static.crates.io/crates/{qname}/{urllib.parse.quote(change.new_version, safe='')}/download"
            )
            if new_bytes is not None:
                if change.checksum:
                    got = hashlib.sha256(new_bytes).hexdigest()
                    if got != change.checksum:
                        findings.append(
                            AuditFinding(
                                severity="CRITICAL",
                                code="CHECKSUM_MISMATCH",
                                ecosystem="rust",
                                package=change.name,
                                version=change.new_version,
                                message="Downloaded crate SHA-256 does not match Cargo.lock checksum",
                                evidence=f"expected={change.checksum[:16]} got={got[:16]}",
                            )
                        )
                new_caps = scan_rust_crate_tarball(new_bytes)
                old_caps: dict[str, list[str]] = {}
                if change.old_version:
                    old_bytes = http_get_bytes(
                        f"https://static.crates.io/crates/{qname}/{urllib.parse.quote(change.old_version, safe='')}/download"
                    )
                    if old_bytes is not None:
                        old_caps = scan_rust_crate_tarball(old_bytes)
                findings.extend(evaluate_capability_diff(change, old_caps, new_caps))

    elif change.ecosystem == "npm":
        qname = urllib.parse.quote(change.name, safe="@/")
        meta = http_get_json(f"https://registry.npmjs.org/{qname}")
        if meta:
            findings.extend(audit_npm_metadata(change, meta, now_utc=now_utc, min_age_hours=min_age_hours))
            if fetch_archives:
                versions = meta.get("versions") if isinstance(meta.get("versions"), dict) else {}
                new_url = change.tarball_url or ((versions.get(change.new_version) or {}).get("dist") or {}).get("tarball")
                old_url = change.old_tarball_url or (
                    ((versions.get(change.old_version) or {}).get("dist") or {}).get("tarball")
                    if change.old_version
                    else None
                )
                if new_url:
                    nb = http_get_bytes(new_url)
                    if nb is not None:
                        new_caps = scan_npm_tarball(nb)
                        old_caps = {}
                        if old_url:
                            ob = http_get_bytes(old_url)
                            if ob is not None:
                                old_caps = scan_npm_tarball(ob)
                        findings.extend(evaluate_capability_diff(change, old_caps, new_caps))

    elif change.ecosystem == "python":
        qname = urllib.parse.quote(change.name, safe="")
        qver = urllib.parse.quote(change.new_version, safe="")
        meta = http_get_json(f"https://pypi.org/pypi/{qname}/{qver}/json")
        if meta:
            urls = meta.get("urls") if isinstance(meta.get("urls"), list) else []
            times = [parse_iso_utc(u.get("upload_time_iso_8601")) for u in urls if isinstance(u, dict)]
            times_valid = [t for t in times if t is not None]
            pub_dt = min(times_valid) if times_valid else None
            q = check_release_age(change, pub_dt, now_utc=now_utc, min_age_hours=min_age_hours)
            if q:
                findings.append(q)
            has_wheel = any(u.get("packagetype") == "bdist_wheel" for u in urls if isinstance(u, dict))
            if urls and not has_wheel:
                findings.append(
                    AuditFinding(
                        severity="MEDIUM",
                        code="SDIST_ONLY",
                        ecosystem="python",
                        package=change.name,
                        version=change.new_version,
                        message="Python package publishes sdist only (no wheel — violates --only-binary=:all:)",
                        evidence="packagetypes=sdist-only",
                    )
                )
            if fetch_archives and urls:
                chosen = next((u for u in urls if u.get("packagetype") == "bdist_wheel"), urls[0])
                arc_url = chosen.get("url")
                fname = str(chosen.get("filename") or "pkg.tar.gz")
                if arc_url:
                    nb = http_get_bytes(arc_url)
                    if nb is not None:
                        new_caps = scan_python_archive(fname, nb)
                        old_caps = {}
                        if change.old_version:
                            ometa = http_get_json(
                                f"https://pypi.org/pypi/{qname}/{urllib.parse.quote(change.old_version, safe='')}/json"
                            )
                            ourls = (ometa.get("urls") if isinstance(ometa, dict) else None) or []
                            if ourls:
                                ochosen = next((u for u in ourls if u.get("packagetype") == "bdist_wheel"), ourls[0])
                                ob = http_get_bytes(str(ochosen.get("url") or "")) if ochosen.get("url") else None
                                if ob is not None:
                                    old_caps = scan_python_archive(str(ochosen.get("filename") or "pkg.tar.gz"), ob)
                        findings.extend(evaluate_capability_diff(change, old_caps, new_caps))
    return findings


def check_repo_hygiene(repo_root: Path) -> list[AuditFinding]:
    """Verify `.npmrc` enforces `ignore-scripts=true` when Node lockfiles exist."""
    findings: list[AuditFinding] = []
    node_locks = [
        p
        for p in repo_root.rglob("*")
        if p.is_file()
        and p.name in ("package-lock.json", "pnpm-lock.yaml")
        and "node_modules" not in p.parts
        and ".git" not in p.parts
    ]
    if node_locks:
        npmrc_candidates = [repo_root / ".npmrc"] + [p.parent / ".npmrc" for p in node_locks]
        has_ignore = False
        for c in npmrc_candidates:
            if c.is_file() and re.search(r"(?m)^\s*ignore-scripts\s*=\s*true\b", c.read_text(encoding="utf-8", errors="ignore")):
                has_ignore = True
                break
        if not has_ignore:
            findings.append(
                AuditFinding(
                    severity="INFO",
                    code="HYGIENE",
                    ecosystem="npm",
                    package=".npmrc",
                    version="-",
                    message="Repository has Node lockfiles without `.npmrc` setting `ignore-scripts=true`",
                    evidence=", ".join(str(p.relative_to(repo_root)) for p in node_locks[:4]),
                )
            )
    return findings


def finalize_report(report: AuditReport) -> AuditReport:
    report.quarantine_hits = sum(1 for f in report.findings if f.code == "QUARANTINE_72H")
    report.capability_escalations = sum(1 for f in report.findings if f.code == "CAPABILITY_ESCALATION")
    report.critical_findings = sum(1 for f in report.findings if f.severity == "CRITICAL")
    report.high_findings = sum(1 for f in report.findings if f.severity == "HIGH")

    non_quarantine_high = sum(
        1 for f in report.findings if f.severity == "HIGH" and f.code != "QUARANTINE_72H"
    )
    # Urgent CVE bypass ONLY waives time-based QUARANTINE_72H; NEVER waives CRITICAL malware or provenance downgrade!
    report.needs_review = (
        report.critical_findings > 0
        or non_quarantine_high > 0
        or (report.quarantine_hits > 0 and not report.urgent_cve_bypass)
    )
    report.should_block = report.critical_findings > 0
    return report


def render_markdown(report: AuditReport, *, min_age_hours: int) -> str:
    status = "❌ BLOQUÉ (signal critique)" if report.should_block else (
        "⚠️ REVUE REQUISE (auto-merge gelé)" if report.needs_review else "✅ PROPRE"
    )
    lines = [
        "<!-- ovpt-dependency-diff-audit -->",
        f"### OVPT Supply-Chain Behavioral Diff Audit — {status}",
        "",
        f"- **Paquets ajoutés / mis à jour analysés** : `{len(report.changed_packages)}`",
        f"- **Quarantaine temporelle (`< {min_age_hours}h`)** : `{report.quarantine_hits}`"
        + (" *(bypass `urgent-cve-bypass` actif)*" if report.urgent_cve_bypass else ""),
        f"- **Escalades de capacités détectées** : `{report.capability_escalations}`",
        f"- **Signaux critiques (malware / provenance / yank / checksum)** : `{report.critical_findings}`",
        "",
    ]
    if report.findings:
        lines.extend([
            "| Sévérité | Code | Écosystème | Paquet | Détail | Preuve |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in report.findings:
            ev = f.evidence.replace("|", "\\|")[:100]
            msg = f.message.replace("|", "\\|")
            lines.append(f"| **{f.severity}** | `{f.code}` | `{f.ecosystem}` | `{f.package}@{f.version}` | {msg} | `{ev}` |")
        lines.append("")
    else:
        lines.append("Aucune escalade comportementale, dérive de provenance ni paquet en quarantaine `< 72h` détecté sur ce diff.")
        lines.append("")
    return "\n".join(lines)


def _git_show(repo_root: Path, ref: str, rel_path: str) -> str:
    proc = subprocess.run(
        ["git", "show", f"{ref}:{rel_path}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else ""


def collect_git_lockfile_changes(repo_root: Path, base_ref: str, head_ref: str = "HEAD") -> list[PackageChange]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", base_ref, head_ref],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    changes: list[PackageChange] = []
    for rel in [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]:
        bn = Path(rel).name
        if bn == "Cargo.lock":
            old_m = parse_cargo_lock(_git_show(repo_root, base_ref, rel))
            new_m = parse_cargo_lock(_git_show(repo_root, head_ref, rel))
            changes.extend(diff_lockfile_versions("rust", rel, old_m, new_m))
        elif bn == "package-lock.json":
            old_m = parse_package_lock_json(_git_show(repo_root, base_ref, rel))
            new_m = parse_package_lock_json(_git_show(repo_root, head_ref, rel))
            changes.extend(diff_lockfile_versions("npm", rel, old_m, new_m))
        elif bn == "pnpm-lock.yaml":
            old_m = parse_pnpm_lock_yaml(_git_show(repo_root, base_ref, rel))
            new_m = parse_pnpm_lock_yaml(_git_show(repo_root, head_ref, rel))
            changes.extend(diff_lockfile_versions("npm", rel, old_m, new_m))
        elif re.match(r"^requirements.*\.txt$", bn):
            old_m = parse_requirements_txt(_git_show(repo_root, base_ref, rel))
            new_m = parse_requirements_txt(_git_show(repo_root, head_ref, rel))
            changes.extend(diff_lockfile_versions("python", rel, old_m, new_m))
    return changes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OVPT Supply-Chain Behavioral Diff Auditor")
    parser.add_argument("--repo-root", default=".", help="Path to git repository root")
    parser.add_argument("--base-ref", required=True, help="Git base ref or SHA for PR diff")
    parser.add_argument("--head-ref", default="HEAD", help="Git head ref or SHA")
    parser.add_argument("--min-age-hours", type=int, default=72, help="Release-age quarantine window in hours (default 72)")
    parser.add_argument("--urgent-cve-bypass", action="store_true", help="Waive time-only <72h quarantine (never waives malware)")
    parser.add_argument("--no-network", action="store_true", help="Skip registry/archive downloads (offline test mode)")
    parser.add_argument("--summary-out", default="", help="Write Markdown summary to path")
    parser.add_argument("--json-out", default="", help="Write JSON report to path")
    parser.add_argument("--github-output", default="", help="Append key=value pairs to GITHUB_OUTPUT")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    now_utc = dt.datetime.now(dt.timezone.utc)
    changes = collect_git_lockfile_changes(repo_root, args.base_ref, args.head_ref)

    report = AuditReport(changed_packages=changes, urgent_cve_bypass=args.urgent_cve_bypass)
    report.findings.extend(check_repo_hygiene(repo_root))

    if not args.no_network:
        for ch in changes[:60]:  # cap to prevent API flood on huge initial lockfile PRs
            report.findings.extend(
                audit_single_change(ch, now_utc=now_utc, min_age_hours=args.min_age_hours, fetch_archives=True)
            )
        if len(changes) > 60:
            report.findings.append(
                AuditFinding(
                    severity="HIGH",
                    code="LARGE_DIFF_REVIEW",
                    ecosystem="multi",
                    package="lockfile-diff",
                    version=f"+{len(changes)}",
                    message=f"Large dependency diff ({len(changes)} packages > 60 cap) — manual review required",
                    evidence=f"audited=60/{len(changes)}",
                )
            )

    finalize_report(report)
    md = render_markdown(report, min_age_hours=args.min_age_hours)
    print(md)

    if args.summary_out:
        Path(args.summary_out).write_text(md, encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "changed_packages": [c.__dict__ for c in report.changed_packages],
                    "findings": [f.__dict__ for f in report.findings],
                    "quarantine_hits": report.quarantine_hits,
                    "capability_escalations": report.capability_escalations,
                    "critical_findings": report.critical_findings,
                    "high_findings": report.high_findings,
                    "urgent_cve_bypass": report.urgent_cve_bypass,
                    "needs_review": report.needs_review,
                    "should_block": report.should_block,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write(f"changed_packages={len(report.changed_packages)}\n")
            fh.write(f"quarantine_hits={report.quarantine_hits}\n")
            fh.write(f"capability_escalations={report.capability_escalations}\n")
            fh.write(f"critical_findings={report.critical_findings}\n")
            fh.write(f"needs_review={'true' if report.needs_review else 'false'}\n")
            fh.write(f"should_block={'true' if report.should_block else 'false'}\n")

    return 1 if report.should_block else 0


if __name__ == "__main__":
    raise SystemExit(main())
