"""Shared data models, path classifiers and git diff helpers for OVPT M327 hygiene gate."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    "playwright-report",
    "test-results",
    ".claude",
    ".ovpt-quality",
    ".ovpt-supply-chain",
    ".ovpt-secret-policy",
    "vendor",
})

TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|e2e|spec|fixtures?|testdata|mocks?|benches|examples)/"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.(?:rs|py|go|ts|tsx|js|jsx)$"
    r"|\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$",
    re.IGNORECASE,
)

GENERATED_PATH_RE = re.compile(
    r"(?:^|/)(?:generated|gen|bindings|migrations|locales|i18n)/"
    r"|\.(?:pb|gen|generated|min|d)\.[A-Za-z0-9]+$"
    r"|(?:Cargo|package|pnpm|uv|poetry)\.lock$"
    r"|package-lock\.json$",
    re.IGNORECASE,
)

E2E_PATH_RE = re.compile(
    r"(?:^|/)(?:e2e|playwright|qa-e2e)[^/]*/"
    r"|\.(?:spec|e2e)\.(?:ts|tsx|js|jsx|mjs|py)$"
    r"|e2e[^/]*\.(?:ts|tsx|js|jsx|mjs|py)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    gate: str
    rule: str
    severity: str  # "error" | "warning"
    path: str
    line: int = 0
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }


@dataclass
class GateResult:
    gate: str
    title: str
    status: str = "PASS"  # "PASS" | "WARN" | "FAIL" | "SKIPPED"
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    def add(self, rule: str, severity: str, path: str, message: str, line: int = 0) -> None:
        self.findings.append(Finding(self.gate, rule, severity, path, line, message))

    def finalize(self) -> GateResult:
        if self.status == "SKIPPED":
            return self
        has_err = any(f.severity == "error" for f in self.findings)
        has_warn = any(f.severity == "warning" for f in self.findings)
        self.status = "FAIL" if has_err else ("WARN" if has_warn else "PASS")
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "title": self.title,
            "status": self.status,
            "errors": sum(1 for f in self.findings if f.severity == "error"),
            "warnings": sum(1 for f in self.findings if f.severity == "warning"),
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class RepoContext:
    root: Path
    mode: str  # "pr-diff" | "full"
    tracked_files: list[str]
    added_files: set[str] = field(default_factory=set)
    modified_files: set[str] = field(default_factory=set)
    added_lines: dict[str, dict[int, str]] = field(default_factory=dict)
    pre_ga_clean_slate: bool = True
    strict_ratchet: bool = False
    run_external_tools: bool = False
    base_ref: str = ""
    head_ref: str = "HEAD"
    _text_cache: dict[str, str | None] = field(default_factory=dict, repr=False)

    @property
    def changed_files(self) -> set[str]:
        return self.added_files | self.modified_files

    def read_text(self, rel_path: str, max_bytes: int = 2_000_000) -> str | None:
        if rel_path in self._text_cache:
            return self._text_cache[rel_path]
        p = self.root / rel_path
        try:
            st = p.stat()
            if st.st_size > max_bytes:
                self._text_cache[rel_path] = None
                return None
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            txt = None
        self._text_cache[rel_path] = txt
        return txt


def is_skipped_path(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    return any(part in SKIP_DIRS for part in parts)


def is_test_path(rel_path: str) -> bool:
    return bool(TEST_PATH_RE.search(rel_path))


def is_generated_path(rel_path: str) -> bool:
    return bool(GENERATED_PATH_RE.search(rel_path))


def is_e2e_path(rel_path: str) -> bool:
    return bool(E2E_PATH_RE.search(rel_path))


def has_allow_comment(lines: list[str], line_idx: int) -> bool:
    """Return True when line_idx (0-based) or up to 2 preceding lines contain ALLOW(...)."""
    start = max(0, line_idx - 2)
    for idx in range(start, min(len(lines), line_idx + 1)):
        txt = lines[idx]
        if re.search(r"(?://|#|/\*)\s*ALLOW\([^)]+\)", txt, re.IGNORECASE):
            return True
    return False


GIT_SAFE_CONFIG: tuple[str, ...] = (
    "-c", "color.diff=false",
    "-c", "color.ui=false",
    "-c", "core.quotePath=false",
    "-c", "diff.noprefix=false",
)


def git_tracked_files(root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", *GIT_SAFE_CONFIG, "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout:
        items = [x for x in proc.stdout.decode("utf-8", errors="replace").split("\0") if x]
        return sorted(items)
    found: list[str] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if not is_skipped_path(rel):
            found.append(rel)
    return sorted(found)


def collect_git_diff(root: Path, base_ref: str, head_ref: str) -> tuple[set[str], set[str], dict[str, dict[int, str]]]:
    """Return (added_files, modified_files, added_lines_by_file) between base_ref and head_ref."""
    added_files: set[str] = set()
    modified_files: set[str] = set()
    added_lines: dict[str, dict[int, str]] = {}

    name_proc = subprocess.run(
        [
            "git",
            *GIT_SAFE_CONFIG,
            "-C",
            str(root),
            "diff",
            "--no-ext-diff",
            "--no-color",
            "--name-status",
            "--diff-filter=ACMR",
            "-z",
            f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
        check=False,
    )
    if name_proc.returncode != 0:
        name_proc = subprocess.run(
            [
                "git",
                *GIT_SAFE_CONFIG,
                "-C",
                str(root),
                "diff",
                "--no-ext-diff",
                "--no-color",
                "--name-status",
                "--diff-filter=ACMR",
                "-z",
                base_ref,
                head_ref,
            ],
            capture_output=True,
            check=False,
        )
    tokens = [t.decode("utf-8", errors="replace") for t in name_proc.stdout.split(b"\0") if t]
    ti = 0
    while ti < len(tokens):
        status = tokens[ti]
        ti += 1
        if status.startswith(("R", "C")):
            if ti + 1 < len(tokens):
                modified_files.add(tokens[ti + 1].strip())
                ti += 2
            else:
                break
        elif ti < len(tokens):
            rel = tokens[ti].strip()
            ti += 1
            if status.startswith("A"):
                added_files.add(rel)
            elif status.startswith("M"):
                modified_files.add(rel)

    diff_proc = subprocess.run(
        [
            "git",
            *GIT_SAFE_CONFIG,
            "-C",
            str(root),
            "diff",
            "--no-ext-diff",
            "--unified=0",
            "--no-color",
            f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if diff_proc.returncode != 0:
        diff_proc = subprocess.run(
            [
                "git",
                *GIT_SAFE_CONFIG,
                "-C",
                str(root),
                "diff",
                "--no-ext-diff",
                "--unified=0",
                "--no-color",
                base_ref,
                head_ref,
            ],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )

    cur_file: str | None = None
    cur_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for raw in diff_proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
            continue
        if raw.startswith("+++ "):
            cur_file = None
            continue
        m = hunk_re.match(raw)
        if m:
            cur_line = int(m.group(1))
            continue
        if cur_file is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added_lines.setdefault(cur_file, {})[cur_line] = raw[1:]
            cur_line += 1
    return added_files, modified_files, added_lines
