"""G1 (Rust dead code & unused deps) and G3 (Python/Shell hygiene & junk ban)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .models import GateResult, RepoContext, has_allow_comment, is_skipped_path, is_test_path

RUST_ALLOW_RE = re.compile(
    r"#!?\s*\[\s*allow\s*\(([^)]*)\)\s*\]",
    re.IGNORECASE,
)
FORBIDDEN_ALLOW_TOKENS = (
    "dead_code",
    "unused",
    "unused_imports",
    "unused_variables",
    "unused_mut",
    "unused_assignments",
    "unused_macros",
    "unreachable_code",
    "clippy::all",
)

JUNK_FILE_RE = re.compile(
    r"(?:^|/)__pycache__/"
    r"|\.(?:pyc|pyo|bak|orig|rej|swp|swo)$"
    r"|~$"
    r"|(?:^|/)\._[^/]+$"
    r"|(?:^|/)\.DS_Store$",
    re.IGNORECASE,
)


def _find_rust_cfg_test_lines(lines: list[str]) -> set[int]:
    """Return 1-based line numbers inside #[cfg(test)] mod ... { ... } blocks."""
    in_test_lines: set[int] = set()
    pending_cfg_test = False
    brace_depth = 0
    in_block = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not in_block:
            if re.search(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]", stripped):
                pending_cfg_test = True
                in_test_lines.add(idx)
                continue
            if pending_cfg_test:
                in_test_lines.add(idx)
                if "{" in stripped:
                    brace_depth = stripped.count("{") - stripped.count("}")
                    in_block = brace_depth > 0
                    pending_cfg_test = False
                elif stripped.endswith(";"):
                    pending_cfg_test = False
        else:
            in_test_lines.add(idx)
            brace_depth += stripped.count("{") - stripped.count("}")
            if brace_depth <= 0:
                in_block = False
                brace_depth = 0
    return in_test_lines


def _find_serde_deny_unknown_struct_lines(lines: list[str]) -> set[int]:
    """Return 1-based line numbers inside structs marked #[serde(deny_unknown_fields)]."""
    exempt_lines: set[int] = set()
    pending_serde = False
    in_struct = False
    brace_depth = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not in_struct:
            if "deny_unknown_fields" in stripped and "serde" in stripped:
                pending_serde = True
                continue
            if pending_serde:
                if stripped.startswith(("#[", "//", "/*")) or not stripped:
                    continue
                if re.search(r"\bstruct\b", stripped):
                    if "{" in stripped:
                        brace_depth = stripped.count("{") - stripped.count("}")
                        in_struct = brace_depth > 0
                        exempt_lines.add(idx)
                    pending_serde = False
                else:
                    pending_serde = False
        else:
            exempt_lines.add(idx)
            brace_depth += stripped.count("{") - stripped.count("}")
            if brace_depth <= 0:
                in_struct = False
                brace_depth = 0
    return exempt_lines


def _extract_forbidden_allows(line: str) -> list[str]:
    hits: list[str] = []
    for match in RUST_ALLOW_RE.finditer(line):
        inner = match.group(1)
        tokens = [t.strip().lower() for t in inner.split(",") if t.strip()]
        for tok in tokens:
            if tok in FORBIDDEN_ALLOW_TOKENS or tok.startswith("unused_"):
                hits.append(tok)
    return hits


def _run_cargo_machete(root: Path, cargo_roots: list[Path]) -> tuple[int, list[tuple[str, str]]]:
    """Run offline cargo-machete if installed and return (unused_count, [(manifest, dep)])."""
    machete_bin = shutil.which("cargo-machete")
    if not machete_bin:
        return -1, []
    unused: list[tuple[str, str]] = []
    for croot in cargo_roots:
        proc = subprocess.run(
            [machete_bin, "--with-metadata", str(croot)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            continue
        cur_crate = croot.relative_to(root).as_posix() if croot != root else "Cargo.toml"
        for raw in (proc.stdout + "\n" + proc.stderr).splitlines():
            s = raw.strip()
            if s.startswith("cargo-machete found the following unused dependencies"):
                continue
            if " -- " in s and s.endswith(":"):
                cur_crate = s.split(" -- ", 1)[1].rstrip(":").strip()
            elif s.startswith("- ") or (raw.startswith("\t") and s):
                dep = s.lstrip("- ").strip()
                if dep:
                    unused.append((cur_crate, dep))
    return len(unused), unused


def run_g1_rust(ctx: RepoContext, enabled: bool) -> GateResult:
    res = GateResult("G1", "Zéro Code Mort Rust")
    if not enabled:
        res.status = "SKIPPED"
        return res

    rust_files = [
        f for f in ctx.tracked_files
        if f.endswith(".rs") and not is_skipped_path(f) and not is_test_path(f)
    ]
    unjustified_total = 0
    justified_allow = 0
    justified_serde = 0
    diff_violations = 0

    for rel in rust_files:
        text = ctx.read_text(rel)
        if text is None:
            continue
        lines = text.splitlines()
        cfg_test_lines = _find_rust_cfg_test_lines(lines)
        serde_struct_lines = _find_serde_deny_unknown_struct_lines(lines)
        diff_lines = ctx.added_lines.get(rel, {})

        for lineno, line in enumerate(lines, start=1):
            if lineno in cfg_test_lines:
                continue
            hits = _extract_forbidden_allows(line)
            if not hits:
                continue
            if has_allow_comment(lines, lineno - 1):
                justified_allow += 1
                continue
            if lineno in serde_struct_lines and all(h == "dead_code" for h in hits):
                justified_serde += 1
                continue
            unjustified_total += 1
            toks = ", ".join(hits)
            if ctx.mode == "pr-diff":
                if lineno in diff_lines or rel in ctx.added_files:
                    diff_violations += 1
                    res.add(
                        "rust-unjustified-allow",
                        "error",
                        rel,
                        f"#[allow({toks})] ajouté sans commentaire obligatoire `// ALLOW(reason): ...`",
                        lineno,
                    )
            else:
                sev = "error" if ctx.strict_ratchet else "warning"
                res.add(
                    "rust-unjustified-allow",
                    sev,
                    rel,
                    f"#[allow({toks})] non justifié (ajouter `// ALLOW(reason): ...` ou supprimer le code mort)",
                    lineno,
                )

    unused_deps = -1
    if ctx.run_external_tools:
        cargo_roots: list[Path] = []
        if (ctx.root / "Cargo.toml").is_file():
            cargo_roots.append(ctx.root)
        elif (ctx.root / "backend" / "Cargo.toml").is_file():
            cargo_roots.append(ctx.root / "backend")
        else:
            for f in ctx.tracked_files:
                if f.endswith("/Cargo.toml") and f.count("/") <= 2:
                    cargo_roots.append((ctx.root / f).parent)
        if cargo_roots:
            unused_deps, dep_hits = _run_cargo_machete(ctx.root, cargo_roots[:10])
            for manifest, dep in dep_hits:
                sev = "error" if (ctx.mode == "pr-diff" and any(f.endswith("Cargo.toml") for f in ctx.changed_files)) or ctx.strict_ratchet else "warning"
                res.add("rust-unused-dep", sev, manifest, f"Dépendance Cargo inutilisée détectée par cargo-machete: `{dep}`")

    res.metrics = {
        "rust_files_scanned": len(rust_files),
        "dead_code_allows": unjustified_total,
        "justified_allow_comments": justified_allow,
        "justified_serde_deny_unknown_fields": justified_serde,
        "diff_allow_violations": diff_violations,
        "unused_deps": unused_deps,
    }
    return res.finalize()


def run_g3_python_shell(ctx: RepoContext, enabled: bool) -> GateResult:
    res = GateResult("G3", "Zéro Code Mort Python & Shell")
    if not enabled:
        res.status = "SKIPPED"
        return res

    target_files = sorted(ctx.changed_files) if ctx.mode == "pr-diff" else ctx.tracked_files
    junk_hits = 0
    for rel in target_files:
        if JUNK_FILE_RE.search(rel):
            junk_hits += 1
            res.add("tracked-junk-file", "error", rel, "Artefact temporaire/compilé interdit dans Git (.pyc, __pycache__, backup, ._*)")

    py_files = [
        f for f in target_files
        if f.endswith(".py") and not is_skipped_path(f) and (ctx.root / f).is_file()
    ]
    sh_files = [
        f for f in target_files
        if f.endswith(".sh") and not is_skipped_path(f) and (ctx.root / f).is_file()
    ]

    ruff_issues = 0
    shellcheck_issues = 0

    if ctx.run_external_tools and py_files:
        ruff_bin = shutil.which("ruff")
        if ruff_bin:
            proc = subprocess.run(
                [
                    ruff_bin,
                    "check",
                    "--no-cache",
                    "--output-format=json",
                    "--select=F401,F811,F821,F823,F841,E9,B006,B007,B018",
                    *[str(ctx.root / f) for f in py_files],
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.stdout.strip():
                try:
                    items = json.loads(proc.stdout)
                except json.JSONDecodeError:
                    items = []
                for it in items:
                    fpath = Path(it.get("filename", "")).resolve()
                    try:
                        rel = fpath.relative_to(ctx.root.resolve()).as_posix()
                    except ValueError:
                        rel = str(it.get("filename", ""))
                    line = int((it.get("location") or {}).get("row", 0))
                    code = str(it.get("code") or "RUFF")
                    msg = str(it.get("message") or "")
                    if ctx.mode == "pr-diff" and rel not in ctx.added_files and line not in ctx.added_lines.get(rel, {}):
                        continue
                    ruff_issues += 1
                    sev = "error" if (ctx.mode == "pr-diff" or ctx.strict_ratchet) else "warning"
                    res.add(f"ruff-{code}", sev, rel, f"{code}: {msg}", line)

    if ctx.run_external_tools and sh_files:
        sc_bin = shutil.which("shellcheck")
        if sc_bin:
            proc = subprocess.run(
                [sc_bin, "-f", "json1", "-S", "warning", *[str(ctx.root / f) for f in sh_files]],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.stdout.strip():
                try:
                    parsed = json.loads(proc.stdout)
                    comments = parsed.get("comments", []) if isinstance(parsed, dict) else []
                except json.JSONDecodeError:
                    comments = []
                for c in comments:
                    fpath = Path(c.get("file", "")).resolve()
                    try:
                        rel = fpath.relative_to(ctx.root.resolve()).as_posix()
                    except ValueError:
                        rel = str(c.get("file", ""))
                    line = int(c.get("line", 0))
                    code = f"SC{c.get('code', '')}"
                    msg = str(c.get("message") or "")
                    if ctx.mode == "pr-diff" and rel not in ctx.added_files and line not in ctx.added_lines.get(rel, {}):
                        continue
                    shellcheck_issues += 1
                    sev = "error" if (ctx.mode == "pr-diff" or ctx.strict_ratchet) else "warning"
                    res.add(f"shellcheck-{code}", sev, rel, f"{code}: {msg}", line)

    res.metrics = {
        "python_files_checked": len(py_files),
        "shell_files_checked": len(sh_files),
        "tracked_junk_files": junk_hits,
        "ruff_issues": ruff_issues,
        "shellcheck_issues": shellcheck_issues,
    }
    return res.finalize()
