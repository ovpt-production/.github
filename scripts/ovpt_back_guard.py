#!/usr/bin/env python3
"""OVPT Global Backend & E2E Static Pre-Commit & CI Mirror Guard (Mandat M331 / M327 Gate G9).

Zero-dependency (Python 3 stdlib only), 100% static analysis on staged diffs (< 1.5s budget;
< 50ms fast exit when no Backend/E2E/SQL/JS/TS/Py file is staged). NEVER runs unit or E2E
test suites locally (test execution belongs exclusively to CI/CD before merge to `dev`).

Enforces 4 permanent static protections across the 8 OVPT repositories (`ovpt-aifm`,
`ovpt-hector`, `ovpt-dam`, `ovpt-scribe`, `ai-guard`, `Unleash`, `ovtp-ops-console`, `ovtp-ops`):

  1. GUARD-RUST-SAFETY   : Blocks `.unwrap()`, `.expect(`, `panic!(`, `todo!(`, `unimplemented!(`,
                           `dbg!(`, `println!(`, `eprintln!(` (calibrated for Rust CLI binaries)
                           and unjustified `#[allow(dead_code|unused*|clippy::all)]` (requiring
                           `// ALLOW(reason): ...`, `#[serde(deny_unknown_fields)]` struct field,
                           or auditable escape hatch) on added/modified Rust production lines,
                           with lexer-accurate `#[cfg(test)]` / `mod tests` tracking.
  2. GUARD-E2E-NO-CHEAT  : Blocks GEMINI.md E2E anti-complacency patterns (`status < 500`,
                           `_safe_click(`, `.click().catch(`, `.isVisible().catch(`,
                           `.fill().catch(`, Python `try/except: pass` via AST, and `page.route(`
                           mocking `/api/` in live E2E suites outside calibrated mock suites).
  3. GUARD-PRE-GA-SQL    : While `OVPT_GA_RELEASED != "1"` (and `PRE_GA_CLEAN_SLATE != "false"`),
                           blocks newly added numbered incremental SQL migrations (`002_*.sql+`,
                           `V2__*.sql+`, timestamped migrations) and historical backfill scripts
                           outside `tests/`/`fixtures/`, reminding to edit the single baseline.
  4. GUARD-NO-DEBUG-LEAK : Blocks `console.log(` / `debugger;` in TS/JS production code (outside
                           tests, CLI scripts, and dedicated loggers) and `breakpoint()` /
                           `pdb.set_trace()` / `ipdb.set_trace()` in Python production code (AST).

Safety invariants:
  - Strictly ignores `nubi` repositories (path, `--git-common-dir`, or any remote) & non-OVPT repos.
  - Never touches Read-Only archives (`10-contre-audit/`, `astra-63-*`, etc.).
  - Never blocks automatic merges/rebases/cherry-picks (`MERGE_HEAD`, `REBASE_HEAD`, ...).
  - Single auditable escape hatch (comments only): `ovpt-back-guard-allow: <rule-id> <reason>`.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import subprocess
import sys
import time
import tokenize
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

# ---------------------------------------------------------------------------
# Constants, Repo Scope & Calibration Tables (Phase 1 — 8/8 OVPT Repos)
# ---------------------------------------------------------------------------

OVPT_REPO_NAMES = frozenset({
    "ovpt-aifm",
    "ovpt-hector",
    "ovpt-dam",
    "ovpt-scribe",
    "ai-guard",
    "unleash",
    "ovtp-ops-console",
    "ovtp-ops",
})

RO_ARCHIVE_PREFIXES = (
    "10-contre-audit/",
    "astra-63-",
    "archives-zips-sealed/",
    "m309-r2-reports/",
    "archives-ro-m326-pre-purge/",
)

IGNORED_PATH_PARTS = frozenset({
    ".git",
    "node_modules",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    "coverage",
    "storybook-static",
    "vendor",
    "third_party",
    "__pycache__",
    ".venv",
    "venv",
    "playwright-report",
    "test-results",
    ".ovpt-quality",
    ".ovpt-supply-chain",
    ".ovpt-secret-policy",
})

IGNORED_SUBPATHS = (
    "encyclopedie/site/",
    "docs/compliance/",
    "docs/evidence/",
)

JS_TS_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
RELEVANT_EXTS = JS_TS_EXTS | frozenset({".rs", ".py", ".sql", ".sh"})

GIT_SAFE_CONFIG = (
    "-c", "color.diff=false",
    "-c", "color.ui=false",
    "-c", "core.quotePath=false",
    "-c", "diff.noprefix=false",
)

# Rust paths excluded from production safety checks (tests, benches, examples, build scripts)
RUST_NON_PROD_DIR_RE = re.compile(
    r"(?:^|/)(?:tests|test|benches|examples|fixtures|testdata|mocks)/",
    re.IGNORECASE,
)
RUST_NON_PROD_FILE_RE = re.compile(
    r"(?:^|/)(?:build\.rs|tests?\.rs|test_(?:support|helpers|utils)\.rs|testing\.rs|"
    r"tests?_[^/]+\.rs|[^/]+_tests?\.rs)$",
    re.IGNORECASE,
)
# Calibrated Rust CLI binary files where stdout/stderr `println!`/`eprintln!` are legitimate
RUST_CLI_FILE_RE = re.compile(
    r"(?:^|/)src/bin/[^/]+\.rs$"
    r"|(?:^|/)(?:crates/)?[^/]*-cli/src/"
    r"|(?:^|/)cli(?:/[^/]+)*\.rs$"
    r"|(?:^|/)audit-witness/src/main\.rs$",
    re.IGNORECASE,
)

# E2E path classification (live vs calibrated hermetic/mocked suites)
E2E_FILE_RE = re.compile(
    r"(?:^|/)(?:e2e|playwright|qa-e2e)[^/]*/.*\.(?:ts|tsx|js|jsx|mjs|cjs|py)$"
    r"|\.(?:spec|e2e)\.(?:ts|tsx|js|jsx|mjs|cjs|py)$"
    r"|(?:^|/)[^/]*e2e[^/]*\.(?:ts|tsx|js|jsx|mjs|cjs|py)$"
    r"|(?:^|/)playwright[^/]*\.(?:ts|tsx|js|jsx|mjs|cjs|py)$",
    re.IGNORECASE,
)
E2E_CONFIG_FILE_RE = re.compile(r"(?:^|/)playwright[^/]*\.config\.[a-z0-9]+$", re.IGNORECASE)
E2E_GUARD_SELF_PATHS = frozenset({
    "scripts/hygiene/gate_frontend_e2e.py",
    "scripts/hygiene/gate_front_back_guards.py",
    "scripts/git-hooks/ovpt_back_guard.py",
    "scripts/git-hooks/test_ovpt_back_guard.py",
    "scripts/ovpt_back_guard.py",
    "scripts/test_ovpt_back_guard.py",
    "scripts/test_code_quality_hygiene_gate.py",
})
ESCAPE_SELF_PATHS = frozenset({
    "scripts/git-hooks/ovpt_back_guard.py",
    "scripts/git-hooks/test_ovpt_back_guard.py",
    "scripts/ovpt_back_guard.py",
    "scripts/test_ovpt_back_guard.py",
})
E2E_MOCKED_SUITE_RE = re.compile(
    r"(?:^|/)ci[-_]e2e[-_]mocked/"
    r"|(?:^|/)mock-[^/]+\.spec\.(?:ts|tsx|js|jsx|mjs|cjs)$"
    r"|\.ci-(?:hermetic|e2e)\.(?:test|spec)\."
    r"|(?:^|/)[^/]*hermetic[^/]*\.(?:spec|test)\."
    r"|(?:^|/)mock[-_]fixtures?[^/]*\.(?:ts|js|mjs|py)$"
    r"|(?:^|/)mocks/",
    re.IGNORECASE,
)

# Pre-GA SQL & Backfill patterns
TEST_OR_FIXTURE_PATH_RE = re.compile(
    r"(?:^|/)(?:tests|test|__tests__|__mocks__|fixtures|testdata|mocks|spec|e2e)/"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_tests?\.(?:rs|py|ts|tsx|js|jsx|sql)$",
    re.IGNORECASE,
)
INCREMENTAL_MIGRATION_SQL_RE = re.compile(
    r"(?:^|/)(?:0*(?:[2-9]|[1-9][0-9]+)[_-][^/]*\.sql|"
    r"V(?:0*(?:[2-9]|[1-9][0-9]+)|0*[1-9][0-9]*[._][0-9]+)__[^/]*\.sql)$"
    r"|(?:^|/)migrations/(?:[^/]+/)*[0-9]{8,}[_-][^/]*\.sql$",
    re.IGNORECASE,
)
BACKFILL_SCRIPT_RE = re.compile(
    r"(?:^|/)[^/]*backfill[^/]*\.(?:sql|py|rs|sh|ts|tsx|js|jsx|mjs|cjs)$",
    re.IGNORECASE,
)

# TS/JS debug-leak scope exclusions (tests, configs, CLI/ops scripts, dedicated loggers)
JS_NON_PROD_PATH_RE = re.compile(
    r"(?:^|/)(?:__tests__|__mocks__|tests|test|e2e|playwright|fixtures|mocks|scripts|tools|bin|cli|"
    r"dev|k8s|infra|deploy|\.github|vps-demo/scripts|vps-demo/gate|vps-demo/log-shipper)/"
    r"|\.(?:test|spec|e2e|interaction|stories|contract)\.[a-z0-9]+$"
    r"|(?:^|/)(?:vite|vitest|playwright|eslint|postcss|babel|jest|rollup|webpack|tailwind)\.config\.[a-z0-9]+$"
    r"|(?:^|/)(?:logger|logging|console[_-]?logger|telemetry[_-]?logger)\.(?:ts|tsx|js|jsx|mjs|cjs)$"
    r"|(?:^|/)logger/[^/]+\.(?:ts|tsx|js|jsx|mjs|cjs)$",
    re.IGNORECASE,
)

# Python non-prod test paths for debug-leak checks
PY_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests|test|fixtures|testdata|mocks)/"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_tests?\.py$",
    re.IGNORECASE,
)

# Escape hatch definitions (comment-only, granular scopes)
ALLOW_RULE_SCOPES: dict[str, set[str]] = {
    "guard-rust-safety": {"GUARD-RUST-SAFETY", "rust-panic", "rust-print", "rust-allow"},
    "rust-safety": {"GUARD-RUST-SAFETY", "rust-panic", "rust-print", "rust-allow"},
    "rust-panic": {"rust-panic"},
    "rust-print": {"rust-print"},
    "rust-allow": {"rust-allow"},
    "guard-e2e-no-cheat": {"GUARD-E2E-NO-CHEAT", "e2e-status", "e2e-swallow", "e2e-mock-route"},
    "e2e-no-cheat": {"GUARD-E2E-NO-CHEAT", "e2e-status", "e2e-swallow", "e2e-mock-route"},
    "e2e-status": {"e2e-status"},
    "e2e-swallow": {"e2e-swallow"},
    "e2e-mock-route": {"e2e-mock-route"},
    "guard-pre-ga-sql": {"GUARD-PRE-GA-SQL"},
    "pre-ga-sql": {"GUARD-PRE-GA-SQL"},
    "guard-no-debug-leak": {"GUARD-NO-DEBUG-LEAK", "debug-js", "debug-py"},
    "no-debug-leak": {"GUARD-NO-DEBUG-LEAK", "debug-js", "debug-py"},
    "debug-js": {"debug-js"},
    "debug-py": {"debug-py"},
}

COMMENT_ALLOW_RE = re.compile(
    r"(?://|/\*|#|--)\s*ovpt-back-guard-allow\s*:\s*([A-Za-z0-9_-]+)(.*)",
    re.IGNORECASE,
)

# Guard 1 — Rust regexes
RUST_ALLOW_ATTR_RE = re.compile(r"#!?\s*\[\s*allow\s*\(([^)]*)\)\s*\]", re.IGNORECASE)
RUST_ALLOW_OPEN_RE = re.compile(r"#!?\s*\[\s*allow\s*\(", re.IGNORECASE)
RUST_ALLOW_REASON_COMMENT_RE = re.compile(
    r"(?://|/\*)\s*ALLOW\s*\(([^)]+)\)\s*:?(.*)",
    re.IGNORECASE,
)
RUST_FORBIDDEN_ALLOW_TOKENS = frozenset({
    "dead_code",
    "unused",
    "unused_imports",
    "unused_variables",
    "unused_mut",
    "unused_assignments",
    "unused_macros",
    "unused_must_use",
    "unused_parens",
    "unused_braces",
    "unused_qualifications",
    "unreachable_code",
    "clippy::all",
    "warnings",
})
RUST_PANIC_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        ".unwrap()",
        re.compile(r"\.\s*unwrap\s*\(\s*\)"),
        "`.unwrap()` interdit en Rust production (risque de panic serveur) — propager avec `?`, `ok_or(...)`, ou gérer l'erreur explicitement.",
    ),
    (
        ".expect(...)",
        re.compile(r"\.\s*expect\s*\("),
        "`.expect(...)` interdit en Rust production (risque de panic serveur) — propager via `Result`/`?` avec contexte d'erreur.",
    ),
    (
        "panic!(...)",
        re.compile(r"(?:(?:std|core)::)?\bpanic!\s*[\(\[\{]"),
        "`panic!(...)` interdit en Rust production — retourner une erreur typée `Err(...)`.",
    ),
    (
        "todo!(...)",
        re.compile(r"(?:(?:std|core)::)?\btodo!\s*[\(\[\{]"),
        "`todo!(...)` interdit en Rust production — implémenter la logique ou retourner une erreur dédiée.",
    ),
    (
        "unimplemented!(...)",
        re.compile(r"(?:(?:std|core)::)?\bunimplemented!\s*[\(\[\{]"),
        "`unimplemented!(...)` interdit en Rust production — implémenter la branche ou retourner `Err(...)`.",
    ),
    (
        "dbg!(...)",
        re.compile(r"(?:(?:std|core)::)?\bdbg!\s*[\(\[\{]"),
        "`dbg!(...)` interdit en Rust production — utiliser `tracing::debug!` ou supprimer l'instruction de debug.",
    ),
)
RUST_PRINT_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "println!(...)",
        re.compile(r"(?:(?:std|core)::)?\bprintln!\s*[\(\[\{]"),
        "`println!(...)` interdit en Rust production hors CLI binaire — utiliser `tracing::info!` / `tracing::debug!`.",
    ),
    (
        "eprintln!(...)",
        re.compile(r"(?:(?:std|core)::)?\beprintln!\s*[\(\[\{]"),
        "`eprintln!(...)` interdit en Rust production hors CLI binaire — utiliser `tracing::error!` / `tracing::warn!`.",
    ),
)

# Guard 2 — E2E anti-cheat regexes
E2E_STATUS_LT_500_RE = re.compile(
    r"\b(?:status|status_code|statusCode)(?:\s*\(\s*\))?\s*<\s*500\b"
    r"|\b500\s*>\s*(?:[A-Za-z0-9_$.]+\.)?(?:status|status_code|statusCode)(?:\s*\(\s*\))?\b"
)
E2E_STATUS_TO_BE_LT_500_RE = re.compile(r"\.toBeLessThan\s*\(\s*500\s*\)")
E2E_SAFE_CLICK_RE = re.compile(r"\b(?:_?safe_?click|safeClick)\s*\(")
E2E_SWALLOW_METHODS = frozenset({
    "click", "dblclick", "isvisible", "isenabled", "ischecked",
    "fill", "type", "press", "check", "uncheck", "selectoption",
    "waitfor", "focus", "hover", "tap",
})
E2E_CATCH_CALL_RE = re.compile(r"\.\s*catch\s*\(")
E2E_SKIP_SUBMIT_RE = re.compile(r"without\s+submitting|skipping\s+submit|dry[- ]?run\s+submit", re.IGNORECASE)
E2E_PY_ONELINE_EXCEPT_PASS_RE = re.compile(r"^\s*except\*?\b[^:]*:\s*(?:pass|\.\.\.)\s*(?:#.*)?$")
E2E_PAGE_ROUTE_RE = re.compile(r"\b(?:page|context)\s*\.\s*route\s*\(")
E2E_API_ROUTE_TARGET_RE = re.compile(
    r"""['"`][^'"`]*(?:/api(?:/|\b)|/v[12](?:/|\b)|/graphql\b|\*\*/api|\*\*/v[12])[^'"`]*['"`]"""
    r"|/\\?/(?:api|v[12]|graphql|auth|oidc)(?:\\?/|\b)"
    r"|\.\s*fulfill\s*\(",
    re.IGNORECASE,
)

# Guard 4 — Debug leak regexes
JS_CONSOLE_LOG_RE = re.compile(r"\bconsole\s*\.\s*log\s*\(")
JS_DEBUGGER_RE = re.compile(r"(?<![A-Za-z0-9_$.])\bdebugger\b(?=\s*(?:;|//|/\*|$|\}|\)))")
PY_DEBUG_FALLBACK_RE = re.compile(r"\b(?:breakpoint|(?:i|pu)?pdb\s*\.\s*set_trace)\s*\(")

# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    rule: str
    message: str
    fix_hint: str

    def format_fr(self) -> str:
        loc = f"{self.file}:{self.line}" if self.line > 0 else self.file
        return (
            f"  - [{self.rule}] {loc} — {self.message}\n"
            f"    Correction : {self.fix_hint}"
        )


@dataclass
class FileDiff:
    path: str
    added_lines: dict[int, str]
    removed_lines: list[tuple[int, str]]


# ---------------------------------------------------------------------------
# Git, Scope & Safety Helpers
# ---------------------------------------------------------------------------


def run_git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *GIT_SAFE_CONFIG, "-C", str(repo_root), *args],
        text=True,
        errors="replace",
        capture_output=True,
    )


def resolve_repo_root(explicit: str | None = None) -> Path | None:
    if explicit:
        return Path(explicit).resolve()
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return Path(proc.stdout.strip()).resolve()


def _path_has_nubi(path: Path) -> bool:
    for part in path.parts:
        low = part.lower()
        if low == "nubi" or low.startswith(("nubi-", "nubi_")):
            return True
    return False


def _inspect_repo_git_meta(repo_root: Path) -> tuple[bool, bool, bool]:
    """Return (is_nubi, is_ovpt, merge_or_rebase) in 2 git calls instead of 4."""
    if _path_has_nubi(repo_root):
        return True, False, False

    rp = run_git(repo_root, "rev-parse", "--path-format=absolute", "--git-common-dir", "--git-dir")
    git_dir: Path | None = None
    if rp.returncode == 0:
        rp_lines = [ln.strip() for ln in rp.stdout.splitlines() if ln.strip()]
        if rp_lines and _path_has_nubi(Path(rp_lines[0])):
            return True, False, False
        if len(rp_lines) >= 2:
            git_dir = Path(rp_lines[1])
        elif rp_lines:
            git_dir = Path(rp_lines[0])

    remotes = run_git(repo_root, "remote", "-v")
    origin_url = ""
    if remotes.returncode == 0:
        for line in remotes.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            rname = parts[0].strip()
            url = parts[1].strip().lower().rstrip("/")
            repo_name = url.rsplit("/", 1)[-1].rsplit(":", 1)[-1].removesuffix(".git")
            if repo_name == "nubi" or repo_name.startswith(("nubi-", "nubi_")) or "/nubi" in url or ":nubi" in url:
                return True, False, False
            if rname == "origin" and not origin_url:
                origin_url = url

    if os.environ.get("OVPT_BACK_GUARD_FORCE") == "1":
        is_ovpt = True
    elif origin_url:
        is_ovpt = "ovpt-production/" in origin_url or "ovpt-production:" in origin_url
    else:
        is_ovpt = repo_root.name.lower() in OVPT_REPO_NAMES

    in_merge = bool(
        git_dir
        and any(
            (git_dir / marker).exists()
            for marker in ("MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "rebase-merge", "rebase-apply")
        )
    )
    return False, is_ovpt, in_merge


def is_nubi_repo(repo_root: Path) -> bool:
    """Strict isolation: NEVER read or block any `nubi` repository (path, common-dir, or any remote)."""
    nubi, _, _ = _inspect_repo_git_meta(repo_root)
    return nubi


def is_ovpt_repo(repo_root: Path) -> bool:
    nubi, ovpt, _ = _inspect_repo_git_meta(repo_root)
    return (not nubi) and ovpt


def is_merge_or_rebase_in_progress(repo_root: Path) -> bool:
    _, _, in_merge = _inspect_repo_git_meta(repo_root)
    return in_merge


def normalize_rel(path: str) -> str:
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_ignored_path(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    low = norm.lower()
    if any(low.startswith(p) or f"/{p}" in low for p in RO_ARCHIVE_PREFIXES):
        return True
    if any(sub in low for sub in IGNORED_SUBPATHS):
        return True
    parts = norm.split("/")
    if any(p in IGNORED_PATH_PARTS for p in parts[:-1]):
        return True
    base = parts[-1].lower()
    if base.endswith((".min.js", ".min.css", ".d.ts", ".map")):
        return True
    return False


def is_pre_ga_active(override: bool | None = None) -> bool:
    if override is not None:
        return override
    if os.environ.get("OVPT_GA_RELEASED", "").strip() == "1":
        return False
    pre_ga_env = os.environ.get("PRE_GA_CLEAN_SLATE", "").strip().lower()
    if pre_ga_env in ("0", "false", "no", "off"):
        return False
    return True


def is_rust_prod_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    if not norm.endswith(".rs") or is_ignored_path(norm):
        return False
    if RUST_NON_PROD_DIR_RE.search(norm) or RUST_NON_PROD_FILE_RE.search(norm):
        return False
    return True


def is_rust_cli_file(rel_path: str) -> bool:
    return bool(RUST_CLI_FILE_RE.search(normalize_rel(rel_path)))


def is_e2e_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    if is_ignored_path(norm) or E2E_CONFIG_FILE_RE.search(norm):
        return False
    if norm in E2E_GUARD_SELF_PATHS:
        return False
    return bool(E2E_FILE_RE.search(norm))


def is_calibrated_mock_e2e_file(rel_path: str) -> bool:
    return bool(E2E_MOCKED_SUITE_RE.search(normalize_rel(rel_path)))


def is_js_prod_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    if Path(norm).suffix.lower() not in JS_TS_EXTS or is_ignored_path(norm):
        return False
    return not bool(JS_NON_PROD_PATH_RE.search(norm))


def is_py_prod_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    if not norm.endswith(".py") or is_ignored_path(norm):
        return False
    return not bool(PY_TEST_PATH_RE.search(norm))


def is_relevant_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    if is_ignored_path(norm):
        return False
    ext = Path(norm).suffix.lower()
    return ext in RELEVANT_EXTS


def parse_name_status_z(raw_bytes: bytes) -> tuple[list[str], set[str]]:
    """Parse `git diff --name-status --diff-filter=ACMR -z` -> (all_changed_files, newly_added_files)."""
    tokens = [tok.decode("utf-8", errors="replace") for tok in raw_bytes.split(b"\0") if tok]
    all_files: list[str] = []
    added_files: set[str] = set()
    i = 0
    n = len(tokens)
    while i < n:
        status = tokens[i]
        i += 1
        if status.startswith(("R", "C")):
            if i + 1 < n:
                new_path = normalize_rel(tokens[i + 1])
                all_files.append(new_path)
                added_files.add(new_path)
                i += 2
            else:
                break
        elif i < n:
            path = normalize_rel(tokens[i])
            all_files.append(path)
            if status.startswith("A"):
                added_files.add(path)
            i += 1
    return all_files, added_files


def parse_unified_diff(diff_text: str) -> dict[str, FileDiff]:
    diffs: dict[str, FileDiff] = {}
    cur_file: str | None = None
    new_line = 0
    old_line = 0
    hunk_re = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            cur_file = normalize_rel(line[6:])
            diffs.setdefault(cur_file, FileDiff(path=cur_file, added_lines={}, removed_lines=[]))
            continue
        if line.startswith("--- ") or line.startswith("diff --git "):
            continue
        if cur_file is None:
            continue
        hm = hunk_re.match(line)
        if hm:
            old_line = int(hm.group(1))
            new_line = int(hm.group(2))
            continue
        if line.startswith("+"):
            diffs[cur_file].added_lines[new_line] = line[1:]
            new_line += 1
        elif line.startswith("-"):
            diffs[cur_file].removed_lines.append((old_line, line[1:]))
            old_line += 1
        elif line.startswith(" "):
            old_line += 1
            new_line += 1
    return diffs


def _batch_read_git_blobs(repo_root: Path, specs: list[str]) -> dict[str, str | None]:
    """Read many git objects (`:<path>` or `<sha>:<path>`) in ONE `git cat-file --batch` call."""
    if not specs:
        return {}
    unique_specs = list(dict.fromkeys(specs))
    proc = subprocess.run(
        ["git", *GIT_SAFE_CONFIG, "-C", str(repo_root), "cat-file", "--batch"],
        input=("\n".join(unique_specs) + "\n").encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        return {}
    raw = proc.stdout
    out: dict[str, str | None] = {}
    pos = 0
    total = len(raw)
    for spec in unique_specs:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        header = raw[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        if header.endswith(" missing"):
            out[spec] = None
            continue
        parts = header.split()
        if len(parts) < 3 or not parts[2].isdigit():
            out[spec] = None
            continue
        size = int(parts[2])
        blob = raw[pos : pos + size]
        pos += size + 1
        out[spec] = blob.decode("utf-8", errors="replace") if pos <= total + 1 else None
    return out


# ---------------------------------------------------------------------------
# Escape Hatch Parser (Comment-Scoped, First-Closer Bounded, Granular)
# ---------------------------------------------------------------------------


def _extract_python_comments(content: str) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(content).readline):
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.string))
        return comments
    except (tokenize.TokenError, IndentationError):
        pass
    for lineno, raw in enumerate(content.splitlines(), start=1):
        idx = _find_unquoted_hash(raw)
        if idx is not None:
            comments.append((lineno, raw[idx:]))
    return comments


def _find_unquoted_hash(line: str) -> int | None:
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is None:
            if ch == "#":
                return i
            if ch in ('"', "'"):
                quote = ch
        else:
            if ch == "\\" and i + 1 < n:
                i += 1
            elif ch == quote:
                quote = None
        i += 1
    return None


def _strip_python_comments(content: str) -> list[str]:
    """Strip real `#` comments from Python while preserving string literals (including `#id` selectors)."""
    lines = content.splitlines()
    try:
        comment_cols: dict[int, int] = {}
        for tok in tokenize.generate_tokens(io.StringIO(content).readline):
            if tok.type == tokenize.COMMENT:
                comment_cols.setdefault(tok.start[0], tok.start[1])
        out: list[str] = []
        for idx, raw in enumerate(lines, start=1):
            col = comment_cols.get(idx)
            out.append(raw[:col] if col is not None else raw)
        return out
    except (tokenize.TokenError, IndentationError):
        out = []
        for raw in lines:
            col = _find_unquoted_hash(raw)
            out.append(raw[:col] if col is not None else raw)
        return out


def _extract_rust_comments(content: str) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    i = 0
    n = len(content)
    lineno = 1
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if ch == "\n":
            lineno += 1
            i += 1
            continue
        if ch == "/" and nxt == "/":
            start = i
            while i < n and content[i] != "\n":
                i += 1
            comments.append((lineno, content[start:i]))
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            seg_start = i
            seg_line = lineno
            i += 2
            while i < n and depth > 0:
                c2 = content[i]
                n2 = content[i + 1] if i + 1 < n else ""
                if c2 == "/" and n2 == "*":
                    depth += 1
                    i += 2
                elif c2 == "*" and n2 == "/":
                    depth -= 1
                    i += 2
                elif c2 == "\n":
                    comments.append((seg_line, content[seg_start:i]))
                    lineno += 1
                    i += 1
                    seg_start = i
                    seg_line = lineno
                else:
                    i += 1
            comments.append((seg_line, content[seg_start:i]))
            continue
        if ch in ("r", "b", "c"):
            raw_end = _match_rust_raw_string(content, i)
            if raw_end is not None:
                lineno += content.count("\n", i, raw_end)
                i = raw_end
                continue
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            i += 2 if ch != '"' else 1
            while i < n:
                sc = content[i]
                if sc == "\\" and i + 1 < n:
                    if content[i + 1] == "\n":
                        lineno += 1
                    i += 2
                    continue
                if sc == "\n":
                    lineno += 1
                elif sc == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'" or (ch == "b" and nxt == "'"):
            char_end = _match_rust_char_literal(content, i)
            if char_end is not None:
                i = char_end
                continue
        i += 1
    return comments


def _extract_sql_comments(content: str) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    i = 0
    n = len(content)
    lineno = 1
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if ch == "\n":
            lineno += 1
            i += 1
            continue
        if ch == "-" and nxt == "-":
            start = i
            while i < n and content[i] != "\n":
                i += 1
            comments.append((lineno, content[start:i]))
            continue
        if ch == "/" and nxt == "*":
            seg_start = i
            seg_line = lineno
            i += 2
            while i < n:
                if content[i] == "*" and i + 1 < n and content[i + 1] == "/":
                    i += 2
                    break
                if content[i] == "\n":
                    comments.append((seg_line, content[seg_start:i]))
                    lineno += 1
                    i += 1
                    seg_start = i
                    seg_line = lineno
                else:
                    i += 1
            comments.append((seg_line, content[seg_start:i]))
            continue
        if ch == "'":
            i += 1
            while i < n:
                if content[i] == "'" and i + 1 < n and content[i + 1] == "'":
                    i += 2
                    continue
                if content[i] == "\n":
                    lineno += 1
                elif content[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return comments


def _extract_comments_for_file(rel_path: str, content: str) -> tuple[list[tuple[int, str]], list[str]]:
    """Return ([(lineno, comment_text), ...], code_only_lines_with_strings_blanked)."""
    ext = Path(rel_path).suffix.lower()
    if ext == ".py":
        return _extract_python_comments(content), _strip_python_comments_and_strings(content)
    if ext == ".rs":
        return _extract_rust_comments(content), strip_rust_comments_and_strings(content)
    if ext == ".sql":
        return _extract_sql_comments(content), []
    if ext in JS_TS_EXTS:
        code_lines, comments = _scan_js_source_with_comments(
            content, blank_strings=True, is_jsx=(ext in (".tsx", ".jsx"))
        )
        return comments, code_lines
    comments = []
    for ln, raw in enumerate(content.splitlines(), start=1):
        col = _find_unquoted_hash(raw)
        if col is not None:
            comments.append((ln, raw[col:]))
    return comments, []


def _strip_python_comments_and_strings(content: str) -> list[str]:
    lines = content.splitlines()
    try:
        out_chars = [list(ln) for ln in lines]
        for tok in tokenize.generate_tokens(io.StringIO(content).readline):
            if tok.type in (tokenize.STRING, tokenize.COMMENT):
                (sr, sc), (er, ec) = tok.start, tok.end
                for r in range(sr, min(er, len(out_chars)) + 1):
                    row = out_chars[r - 1]
                    c0 = sc if r == sr else 0
                    c1 = ec if r == er else len(row)
                    for c in range(c0, min(c1, len(row))):
                        row[c] = " "
        return ["".join(r) for r in out_chars]
    except (tokenize.TokenError, IndentationError):
        return []


def parse_escape_hatches(
    rel_path: str, content: str, checked_lines: set[int] | None
) -> tuple[dict[int, set[str]], list[Violation]]:
    """Parse `ovpt-back-guard-allow: <rule-id> <reason>` strictly from lexed real comments."""
    allowed: dict[int, set[str]] = defaultdict(set)
    violations: list[Violation] = []
    norm = normalize_rel(rel_path)
    if norm in ESCAPE_SELF_PATHS or "ovpt-back-guard-allow" not in content.lower():
        return allowed, violations

    comments, code_only = _extract_comments_for_file(norm, content)

    for lineno, ctext in comments:
        if "ovpt-back-guard-allow" not in ctext.lower():
            continue
        m = COMMENT_ALLOW_RE.search(ctext)
        if not m:
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message="Annotation `ovpt-back-guard-allow` malformée (un `<rule-id>` valide est requis après `:`).",
                        fix_hint="Format requis : `// ovpt-back-guard-allow: <rule-id> <justification non vide>` (ou `#` / `--`).",
                    )
                )
            continue

        rule_tok = m.group(1).strip().lower()
        rest = m.group(2)
        closer_m = re.search(r"\*/", rest)
        if closer_m:
            rest = rest[: closer_m.start()]
        rest_clean = re.sub(r"^[\s:–—-]+", "", rest).strip()
        alpha_chars = re.findall(r"[A-Za-z0-9À-ÖØ-öø-ÿ]", rest_clean)

        scopes = ALLOW_RULE_SCOPES.get(rule_tok)
        if not scopes:
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message=f"Règle `{rule_tok}` inconnue dans `ovpt-back-guard-allow`.",
                        fix_hint="Identifiants valides : `rust-safety`, `rust-panic`, `rust-print`, `rust-allow`, `e2e-no-cheat`, `e2e-status`, `e2e-swallow`, `e2e-mock-route`, `pre-ga-sql`, `no-debug-leak`, `debug-js`, `debug-py`.",
                    )
                )
            continue

        if len(alpha_chars) < 4:
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message=f"Annotation `ovpt-back-guard-allow: {rule_tok}` refusée : justification vide ou insuffisante.",
                        fix_hint="Ajoutez une justification explicite non vide dans le commentaire (ex. `// ovpt-back-guard-allow: rust-panic invariant statique compile-time`).",
                    )
                )
            continue

        allowed[lineno].update(scopes)
        allowed[lineno + 1].update(scopes)

    # Reject bare `ovpt-back-guard-allow` written in non-string code outside any comment
    for lineno, code in enumerate(code_only, start=1):
        if "ovpt-back-guard-allow" in code.lower():
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message="Annotation `ovpt-back-guard-allow` malformée (doit être dans un commentaire avec un `<rule-id>`).",
                        fix_hint="Format requis : `// ovpt-back-guard-allow: <rule-id> <justification non vide>` (ou `#` / `--`).",
                    )
                )

    return allowed, violations


def _inside_open_quote(prefix: str, *, is_rust: bool = False) -> bool:
    quote: str | None = None
    i = 0
    n = len(prefix)
    while i < n:
        ch = prefix[i]
        if quote is None:
            if is_rust and ch == "'":
                char_end = _match_rust_char_literal(prefix, i)
                if char_end is not None:
                    i = char_end
                    continue
                # Rust lifetime (`'a`, `'static`) — NOT a string literal!
                i += 1
                continue
            if ch in ('"', "'", "`"):
                quote = ch
        else:
            if ch == "\\" and i + 1 < n:
                i += 1
            elif ch == quote:
                quote = None
        i += 1
    return quote is not None


def is_line_allowed(allowed: dict[int, set[str]], lineno: int, *scopes: str) -> bool:
    alw = allowed.get(lineno, set())
    return any(s in alw for s in scopes)


# ---------------------------------------------------------------------------
# Guard 1 — Rust Lexer, `#[cfg(test)]` Tracker & Safety Checks
# ---------------------------------------------------------------------------


def strip_rust_comments_and_strings(content: str) -> list[str]:
    """Return 0-indexed list of Rust lines with comments, strings, raw strings and char literals blanked."""
    out: list[str] = []
    i = 0
    n = len(content)
    block_comment_depth = 0

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        if block_comment_depth > 0:
            if ch == "/" and nxt == "*":
                block_comment_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_comment_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and content[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Nested block comment
        if ch == "/" and nxt == "*":
            block_comment_depth = 1
            out.append("  ")
            i += 2
            continue

        # Raw strings: r"...", r#"..."#, br"...", br#"..."#, cr"..."
        if ch in ("r", "b", "c"):
            raw_end = _match_rust_raw_string(content, i)
            if raw_end is not None:
                for k in range(i, raw_end):
                    out.append("\n" if content[k] == "\n" else " ")
                i = raw_end
                continue

        # Normal or byte string literal
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            if ch != '"':
                out.append(" ")
                i += 1
            out.append(" ")
            i += 1
            while i < n:
                sc = content[i]
                if sc == "\\" and i + 1 < n:
                    out.append("\n" if content[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                if sc == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if sc == "\n" else " ")
                i += 1
            continue

        # Char literal (distinguished from Rust lifetimes `'a` / `'static`)
        if ch == "'" or (ch == "b" and nxt == "'"):
            char_end = _match_rust_char_literal(content, i)
            if char_end is not None:
                out.append(" " * (char_end - i))
                i = char_end
                continue

        out.append(ch)
        i += 1

    return "".join(out).splitlines()


def _match_rust_raw_string(content: str, start: int) -> int | None:
    n = len(content)
    prev = content[start - 1] if start > 0 else ""
    if prev and (prev.isalnum() or prev == "_"):
        return None
    j = start
    if content[j] in ("b", "c"):
        j += 1
    if j >= n or content[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and content[j] == "#":
        hashes += 1
        j += 1
    if j >= n or content[j] != '"':
        return None
    j += 1
    closing = '"' + ("#" * hashes)
    end_idx = content.find(closing, j)
    if end_idx == -1:
        return n
    return end_idx + len(closing)


def _match_rust_char_literal(content: str, start: int) -> int | None:
    n = len(content)
    j = start
    if content[j] == "b":
        prev = content[start - 1] if start > 0 else ""
        if prev and (prev.isalnum() or prev == "_"):
            return None
        j += 1
    if j >= n or content[j] != "'":
        return None
    j += 1
    if j >= n or content[j] == "\n":
        return None
    if content[j] == "\\":
        j += 2
        while j < n and content[j] not in ("'", "\n") and (j - start) <= 14:
            j += 1
        if j < n and content[j] == "'":
            return j + 1
        return None
    if j + 1 < n and content[j + 1] == "'":
        return j + 2
    return None


RUST_BLOCK_ITEM_KW_RE = re.compile(
    r"\b(?:fn|struct|enum|impl|trait|mod|union|macro_rules!)\b"
)


def _strip_balanced_not_predicates(expr: str) -> str:
    """Remove all `not(...)` predicates with arbitrary nested parentheses."""
    out: list[str] = []
    i = 0
    n = len(expr)
    not_re = re.compile(r"\bnot\s*\(")
    while i < n:
        m = not_re.search(expr, i)
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i : m.start()])
        depth = 1
        j = m.end()
        while j < n and depth > 0:
            if expr[j] == "(":
                depth += 1
            elif expr[j] == ")":
                depth -= 1
            j += 1
        i = j
    return "".join(out)


def _match_cfg_test_attr(line: str, *, inner: bool = False) -> tuple[int, int] | None:
    """Match balanced `#[cfg(...)]` (or `#![cfg(...)]`) evaluating positive `test` predicate (not `not(...)`)."""
    pat = re.compile(r"#!\s*\[\s*cfg\s*\(" if inner else r"#\s*\[\s*cfg\s*\(")
    for m in pat.finditer(line):
        depth = 1
        j = m.end()
        n = len(line)
        while j < n and depth > 0:
            if line[j] == "(":
                depth += 1
            elif line[j] == ")":
                depth -= 1
            j += 1
        if depth != 0:
            continue
        expr = line[m.end() : j - 1]
        k = j
        while k < n and line[k].isspace():
            k += 1
        if k >= n or line[k] != "]":
            continue
        cleaned = _strip_balanced_not_predicates(expr)
        if re.search(r"\btest\b", cleaned):
            return (m.start(), k + 1)
    return None


def find_rust_cfg_test_lines(code_lines: list[str]) -> set[int]:
    """Return 1-based line numbers inside `#[cfg(test)]` items, `#![cfg(test)]` files, or `mod tests { ... }`."""
    n = len(code_lines)
    if any(_match_cfg_test_attr(ln, inner=True) is not None for ln in code_lines):
        return set(range(1, n + 1))

    test_lines: set[int] = set()
    pending_cfg = False
    pending_saw_item = False
    in_block = False
    brace_depth = 0
    mod_tests_re = re.compile(r"\bmod\s+tests?\b")

    for idx, code in enumerate(code_lines, start=1):
        s = code.strip()
        if not in_block:
            span = _match_cfg_test_attr(s, inner=False)
            if span is not None:
                pending_cfg = True
                pending_saw_item = False
                test_lines.add(idx)
                after = (s[: span[0]] + s[span[1] :]).strip()
                if after:
                    if RUST_BLOCK_ITEM_KW_RE.search(after):
                        pending_saw_item = True
                    if "{" in after:
                        brace_depth = after.count("{") - after.count("}")
                        in_block = brace_depth > 0
                        pending_cfg = False
                    elif after.endswith(";") or (not pending_saw_item and (after.endswith(",") or after.count("}") > after.count("{"))):
                        pending_cfg = False
                continue

            if not pending_cfg and mod_tests_re.search(s) and "{" in s:
                test_lines.add(idx)
                brace_depth = s.count("{") - s.count("}")
                in_block = brace_depth > 0
                continue

            if pending_cfg:
                if not s or s.startswith("#["):
                    test_lines.add(idx)
                    continue
                # Unbalanced closing brace ends the enclosing struct/enum — do NOT swallow it!
                if s.count("}") > s.count("{") and not s.startswith("{"):
                    pending_cfg = False
                    pending_saw_item = False
                    continue
                test_lines.add(idx)
                if RUST_BLOCK_ITEM_KW_RE.search(s):
                    pending_saw_item = True
                if "{" in s:
                    brace_depth = s.count("{") - s.count("}")
                    in_block = brace_depth > 0
                    pending_cfg = False
                    pending_saw_item = False
                elif s.endswith(";") or (not pending_saw_item and s.endswith(",")):
                    pending_cfg = False
                    pending_saw_item = False
        else:
            test_lines.add(idx)
            brace_depth += s.count("{") - s.count("}")
            if brace_depth <= 0:
                in_block = False
                brace_depth = 0
    return test_lines


def find_serde_deny_unknown_struct_lines(code_lines: list[str]) -> set[int]:
    """Return 1-based lines inside structs annotated with `#[serde(...deny_unknown_fields...)]`."""
    exempt: set[int] = set()
    in_serde_attr = False
    pending = False
    in_struct_sig = False
    in_struct = False
    depth = 0
    for idx, code in enumerate(code_lines, start=1):
        s = code.strip()
        if not in_struct:
            if re.search(r"#\s*\[\s*serde\s*\(", s):
                in_serde_attr = True
            if in_serde_attr:
                if "deny_unknown_fields" in s:
                    pending = True
                if "]" in s:
                    in_serde_attr = False
                continue
            if pending:
                if not s or s.startswith("#["):
                    continue
                if re.search(r"\bstruct\b", s):
                    in_struct_sig = True
                if in_struct_sig:
                    if "{" in s:
                        depth = s.count("{") - s.count("}")
                        in_struct = depth > 0
                        exempt.add(idx)
                        pending = False
                        in_struct_sig = False
                    elif s.endswith(";"):
                        pending = False
                        in_struct_sig = False
                else:
                    pending = False
        else:
            exempt.add(idx)
            depth += s.count("{") - s.count("}")
            if depth <= 0:
                in_struct = False
                depth = 0
    return exempt


def has_rust_allow_reason_comment(raw_lines: list[str], lineno: int) -> bool:
    """Return True if `// ALLOW(reason): <non-empty>` or `// ALLOW(<specific-reason>)` is on line or <= 2 lines above."""
    start = max(0, lineno - 3)
    for idx in range(start, min(len(raw_lines), lineno)):
        m = RUST_ALLOW_REASON_COMMENT_RE.search(raw_lines[idx])
        if not m:
            continue
        if _inside_open_quote(raw_lines[idx][: m.start()], is_rust=True):
            continue
        tag = m.group(1).strip()
        tail = m.group(2)
        closer = re.search(r"\*/", tail)
        if closer:
            tail = tail[: closer.start()]
        tail_alnum = re.findall(r"[A-Za-z0-9À-ÖØ-öø-ÿ]", tail)
        if len(tail_alnum) >= 3:
            return True
        tag_low = tag.lower()
        if tag_low not in ("reason", "todo", "fixme", "wip", "tmp") and len(re.findall(r"[A-Za-z0-9]", tag)) >= 4:
            return True
    return False


def _extract_rust_allow_tokens(code_lines: list[str], lineno: int) -> tuple[list[str], int]:
    """Extract forbidden lint tokens + opening attr line from single/multi-line `#[allow(...)]` affecting `lineno`."""
    idx = lineno - 1
    code = code_lines[idx]
    low = code.lower()

    # Case 1: line contains `#[allow(` (single-line or opening of multi-line)
    if "allow" in low and "[" in code:
        segment = code
        if RUST_ALLOW_OPEN_RE.search(code) and not RUST_ALLOW_ATTR_RE.search(code):
            for nxt in range(idx + 1, min(len(code_lines), idx + 8)):
                segment += " " + code_lines[nxt]
                if ")]" in code_lines[nxt] or ")" in code_lines[nxt]:
                    break
        return _parse_allow_segment(segment), lineno

    # Case 2: line adds a forbidden lint token inside an existing multi-line `#[allow(...)]` opened above
    if not any(tok in low for tok in ("dead_code", "unused", "unreachable_code", "clippy::all", "warnings")):
        return [], lineno
    for prev in range(idx - 1, max(-1, idx - 8), -1):
        prev_code = code_lines[prev]
        if ")]" in prev_code:
            return [], lineno
        if RUST_ALLOW_OPEN_RE.search(prev_code) and not RUST_ALLOW_ATTR_RE.search(prev_code):
            cleaned = re.sub(r"[)\]\s]+", "", code)
            hits: list[str] = []
            for raw_tok in cleaned.split(","):
                tok = raw_tok.strip().lower()
                if tok in RUST_FORBIDDEN_ALLOW_TOKENS or tok.startswith("unused_"):
                    hits.append(tok)
            return hits, prev + 1
    return [], lineno


def _parse_allow_segment(segment: str) -> list[str]:
    hits: list[str] = []
    for match in RUST_ALLOW_ATTR_RE.finditer(segment):
        for raw_tok in match.group(1).split(","):
            tok = raw_tok.strip().lower()
            if tok in RUST_FORBIDDEN_ALLOW_TOKENS or tok.startswith("unused_"):
                hits.append(tok)
    return hits


def check_guard_rust_safety(
    rel_path: str,
    content: str,
    checked_lines: set[int] | None,
    allowed: dict[int, set[str]],
) -> list[Violation]:
    if not is_rust_prod_file(rel_path):
        return []

    raw_lines = content.splitlines()
    code_lines = strip_rust_comments_and_strings(content)
    cfg_test_lines = find_rust_cfg_test_lines(code_lines)
    serde_exempt_lines = find_serde_deny_unknown_struct_lines(code_lines)
    is_cli = is_rust_cli_file(rel_path)

    violations: list[Violation] = []
    for lineno in range(1, len(code_lines) + 1):
        if checked_lines is not None and lineno not in checked_lines:
            continue
        if lineno in cfg_test_lines:
            continue
        code = code_lines[lineno - 1]
        if not code.strip():
            continue

        # 1. Panics / unwrap / expect / todo / unimplemented / dbg
        if not is_line_allowed(allowed, lineno, "GUARD-RUST-SAFETY", "rust-panic"):
            for label, pat, hint in RUST_PANIC_PATTERNS:
                if pat.search(code):
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-RUST-SAFETY",
                            message=f"Appel `{label}` détecté en code Rust production (hors `#[cfg(test)]`).",
                            fix_hint=hint,
                        )
                    )

        # 2. println! / eprintln! outside calibrated CLI binaries
        if not is_cli and not is_line_allowed(allowed, lineno, "GUARD-RUST-SAFETY", "rust-print"):
            for label, pat, hint in RUST_PRINT_PATTERNS:
                if pat.search(code):
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-RUST-SAFETY",
                            message=f"Sortie brute `{label}` détectée en Rust production (hors binaire CLI).",
                            fix_hint=hint,
                        )
                    )

        # 3. Unjustified #[allow(dead_code | unused* | clippy::all | warnings)]
        bad_allows, open_ln = _extract_rust_allow_tokens(code_lines, lineno)
        if bad_allows:
            if open_ln != lineno and (checked_lines is None or open_ln in checked_lines):
                continue
            if (
                is_line_allowed(allowed, lineno, "GUARD-RUST-SAFETY", "rust-allow")
                or is_line_allowed(allowed, open_ln, "GUARD-RUST-SAFETY", "rust-allow")
                or has_rust_allow_reason_comment(raw_lines, lineno)
                or has_rust_allow_reason_comment(raw_lines, open_ln)
                or (
                    (lineno in serde_exempt_lines or open_ln in serde_exempt_lines)
                    and all(t == "dead_code" for t in bad_allows)
                )
            ):
                continue
            toks = ", ".join(bad_allows)
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-RUST-SAFETY",
                    message=f"Attribut `#[allow({toks})]` ajouté sans justification obligatoire.",
                    fix_hint="Supprimez le code mort ou ajoutez `// ALLOW(reason): <motif explicite>` sur la ligne (ou juste au-dessus).",
                )
            )

    return violations


# ---------------------------------------------------------------------------
# Guard 2 — E2E Anti-Complacency (`GUARD-E2E-NO-CHEAT`)
# ---------------------------------------------------------------------------


JS_REGEX_PREFIX_CHARS = frozenset("([{,;:=!?&|+-*%^~")
JS_REGEX_PREFIX_WORDS = frozenset({"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "await", "yield"})


def _can_start_js_regex(prev_text: str) -> bool:
    s = prev_text.rstrip()
    if not s:
        return True
    if s[-1] == "<":
        return False
    if s[-1] in JS_REGEX_PREFIX_CHARS:
        return True
    m = re.search(r"([A-Za-z_$][A-Za-z0-9_$]*)$", s)
    return bool(m and m.group(1) in JS_REGEX_PREFIX_WORDS)


JSX_EXPR_QUOTE_PREFIX_CHARS = frozenset("=([{,:?+&|!;")
JSX_EXPR_QUOTE_PREFIX_WORDS = frozenset({
    "return", "case", "throw", "typeof", "in", "of", "await", "yield", "import", "export", "from",
})


def _is_jsx_text_apostrophe(content: str, idx: int) -> bool:
    """Detect prose apostrophes in JSX/TSX (`It's`, `L'état`, `Users' list`) without breaking JS single-quoted strings."""
    # Any single quote preceded by a JS expression delimiter or keyword is ALWAYS a JS string literal
    before = content[max(0, idx - 64) : idx].rstrip()
    if before:
        if before[-1] in JSX_EXPR_QUOTE_PREFIX_CHARS:
            return False
        wm = re.search(r"([A-Za-z_$][A-Za-z0-9_$]*)$", before)
        if wm and wm.group(1) in JSX_EXPR_QUOTE_PREFIX_WORDS:
            return False

    prev_ch = content[idx - 1] if idx > 0 else ""
    next_ch = content[idx + 1] if idx + 1 < len(content) else ""
    if prev_ch.isalpha() and next_ch.isalpha():
        return True

    # Only treat as unclosed JSX prose apostrophe if there is no unescaped closing `'` before `<` or `\n`
    j = idx + 1
    n = len(content)
    while j < n and content[j] != "\n":
        if content[j] == "\\" and j + 1 < n:
            j += 2
            continue
        if content[j] == "'":
            return False
        if content[j] == "<":
            return True
        j += 1
    return True


def _match_js_regex_literal(content: str, start: int) -> int | None:
    n = len(content)
    j = start + 1
    in_class = False
    while j < n:
        c = content[j]
        if c == "\n":
            return None
        if c == "\\" and j + 1 < n:
            if content[j + 1] == "\n":
                return None
            j += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            j += 1
            while j < n and content[j].isalpha():
                j += 1
            return j
        j += 1
    return None


def _scan_js_source_with_comments(
    content: str, *, blank_strings: bool, is_jsx: bool = False
) -> tuple[list[str], list[tuple[int, str]]]:
    """Scan JS/TS/JSX source tracking comments, single/double quotes (closed on NL), regexes & `${...}` template stacks."""
    out: list[str] = []
    comments: list[tuple[int, str]] = []
    i = 0
    n = len(content)
    lineno = 1
    in_block = False
    block_seg_start = 0
    block_seg_line = 1
    quote: str | None = None
    # Stack of brace depths for `${ ... }` expressions nested inside template literals
    tmpl_expr_depths: list[int] = []

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        if in_block:
            if ch == "*" and nxt == "/":
                comments.append((block_seg_line, content[block_seg_start : i + 2]))
                in_block = False
                out.append("  ")
                i += 2
            elif ch == "\n":
                comments.append((block_seg_line, content[block_seg_start:i]))
                out.append("\n")
                lineno += 1
                i += 1
                block_seg_start = i
                block_seg_line = lineno
            else:
                out.append(" ")
                i += 1
            continue

        if quote is not None:
            if ch == "\\" and i + 1 < n:
                if content[i + 1] == "\n":
                    lineno += 1
                out.append(("\n" if content[i + 1] == "\n" else "  ") if blank_strings else (ch + content[i + 1]))
                i += 2
                continue
            if quote == "`" and ch == "$" and nxt == "{":
                tmpl_expr_depths.append(1)
                quote = None
                out.append("  " if blank_strings else "${")
                i += 2
                continue
            if ch == "\n":
                lineno += 1
                if quote in ('"', "'"):
                    quote = None
                out.append("\n")
                i += 1
                continue
            if ch == quote:
                quote = None
                out.append(" " if blank_strings else ch)
            else:
                out.append(" " if blank_strings else ch)
            i += 1
            continue

        if ch == "\n":
            lineno += 1
            out.append("\n")
            i += 1
            continue

        if ch == "/" and nxt == "/":
            start = i
            while i < n and content[i] != "\n":
                out.append(" ")
                i += 1
            comments.append((lineno, content[start:i]))
            continue

        if ch == "/" and nxt == "*":
            in_block = True
            block_seg_start = i
            block_seg_line = lineno
            out.append("  ")
            i += 2
            continue

        if tmpl_expr_depths:
            if ch == "{":
                tmpl_expr_depths[-1] += 1
            elif ch == "}":
                tmpl_expr_depths[-1] -= 1
                if tmpl_expr_depths[-1] == 0:
                    tmpl_expr_depths.pop()
                    quote = "`"
                    out.append(" " if blank_strings else "}")
                    i += 1
                    continue

        if ch == "/" and nxt not in ("/", "*", "\n", "") and _can_start_js_regex("".join(out[-32:])):
            re_end = _match_js_regex_literal(content, i)
            if re_end is not None:
                out.append(" " * (re_end - i) if blank_strings else content[i:re_end])
                i = re_end
                continue

        if ch in ('"', "'", "`"):
            if ch == "'" and is_jsx and _is_jsx_text_apostrophe(content, i):
                out.append(ch)
                i += 1
                continue
            quote = ch
            out.append(" " if blank_strings else ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    if in_block:
        comments.append((block_seg_line, content[block_seg_start:n]))
    return "".join(out).splitlines(), comments


def strip_js_comments_keep_strings(content: str, *, is_jsx: bool = False) -> list[str]:
    """Strip `//` and `/* ... */` comments in JS/TS while preserving string/regex literals and line numbers."""
    lines, _ = _scan_js_source_with_comments(content, blank_strings=False, is_jsx=is_jsx)
    return lines


def strip_js_comments_and_strings(content: str, *, is_jsx: bool = False) -> list[str]:
    """Strip JS/TS comments, string/template literals and regex literals for production debug-leak detection."""
    lines, _ = _scan_js_source_with_comments(content, blank_strings=True, is_jsx=is_jsx)
    return lines


def _is_cleanup_only_try_body(try_node: ast.Try) -> bool:
    """Allow `try: cleanup.close() except Exception: pass` solely for teardown/cleanup calls."""
    cleanup_names = frozenset({"close", "aclose", "dispose", "unlink", "rmtree", "remove", "kill", "terminate", "stop", "quit"})
    if len(try_node.body) > 3:
        return False
    for stmt in try_node.body:
        if not isinstance(stmt, ast.Expr):
            return False
        val = stmt.value
        if isinstance(val, ast.Await):
            val = val.value
        if not isinstance(val, ast.Call):
            return False
        fn = val.func
        name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
        if name.lower() not in cleanup_names:
            return False
    return True


def _find_python_swallowed_except_pairs(content: str) -> list[tuple[int, int]]:
    """Use Python AST (Try & TryStar) to locate `(handler_lineno, pass_lineno)` outside teardown cleanups."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return [
            (idx, idx)
            for idx, ln in enumerate(content.splitlines(), start=1)
            if E2E_PY_ONELINE_EXCEPT_PASS_RE.match(ln)
        ]

    try_types = (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)

    # Track Try/TryStar nodes that live inside a `finally` block (cleanup-only)
    finally_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, try_types) and node.finalbody:
            for fstmt in node.finalbody:
                for sub in ast.walk(fstmt):
                    finally_nodes.add(id(sub))

    bad_pairs: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, try_types):
            continue
        if id(node) in finally_nodes or _is_cleanup_only_try_body(node):
            continue
        for handler in node.handlers:
            body = handler.body
            if not body:
                continue
            is_pass_only = all(
                isinstance(st, ast.Pass)
                or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis)
                for st in body
            )
            if is_pass_only:
                h_ln = getattr(handler, "lineno", 1)
                p_ln = getattr(body[0], "lineno", h_ln) or h_ln
                bad_pairs.append((h_ln, p_ln))
    return sorted(set(bad_pairs))


def _preceding_method_before_catch(window: str, dot_catch_pos: int) -> str | None:
    """Walk backward from `.catch(` (or `?.catch(`) across balanced `(...)` to return the chained method name."""
    j = dot_catch_pos - 1
    while j >= 0 and window[j].isspace():
        j -= 1
    if j >= 0 and window[j] == "?":
        j -= 1
        while j >= 0 and window[j].isspace():
            j -= 1
    if j < 0 or window[j] != ")":
        return None
    depth = 1
    j -= 1
    quote: str | None = None
    while j >= 0 and depth > 0:
        ch = window[j]
        if quote is not None:
            if ch == quote:
                # Count preceding backslashes to know if escaped
                bs = 0
                k = j - 1
                while k >= 0 and window[k] == "\\":
                    bs += 1
                    k -= 1
                if bs % 2 == 0:
                    quote = None
            j -= 1
            continue
        if ch in ('"', "'", "`"):
            quote = ch
        elif ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
        j -= 1
    if depth != 0:
        return None
    while j >= 0 and window[j].isspace():
        j -= 1
    end_id = j + 1
    while j >= 0 and (window[j].isalnum() or window[j] == "_"):
        j -= 1
    ident = window[j + 1 : end_id]
    if not ident:
        return None
    while j >= 0 and window[j].isspace():
        j -= 1
    if j >= 0 and window[j] == ".":
        return ident.lower()
    return None


def _line_has_ui_action_catch(scan_lines: list[str], lineno: int) -> bool:
    """Detect `.click(...).catch(`, `.fill(fn()).catch(`, multiline `.click({\n ...\n }).catch(`, etc."""
    line = scan_lines[lineno - 1]
    if not E2E_CATCH_CALL_RE.search(line):
        return False
    start_ln = max(1, lineno - 12)
    prefix = "\n".join(scan_lines[start_ln - 1 : lineno - 1])
    base_offset = len(prefix) + (1 if prefix else 0)
    window = (prefix + "\n" + line) if prefix else line
    for m in E2E_CATCH_CALL_RE.finditer(line):
        method = _preceding_method_before_catch(window, base_offset + m.start())
        if method and method in E2E_SWALLOW_METHODS:
            return True
    return False


def _check_e2e_line(
    rel_path: str,
    lineno: int,
    line: str,
    raw_line: str,
    scan_lines: list[str],
    allowed: dict[int, set[str]],
    *,
    is_py: bool,
    is_mocked_suite: bool,
) -> list[Violation]:
    violations: list[Violation] = []

    if not is_line_allowed(allowed, lineno, "GUARD-E2E-NO-CHEAT", "e2e-swallow"):
        if E2E_SKIP_SUBMIT_RE.search(raw_line):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-E2E-NO-CHEAT",
                    message="Simulation sans soumission réelle (`without submitting`) interdite en E2E (règle GEMINI.md).",
                    fix_hint="Exécutez le parcours métier complet jusqu'au bout (clic Envoyer/Créer + vérification résultat/API/BDD).",
                )
            )

    if not line.strip():
        return violations

    if not is_line_allowed(allowed, lineno, "GUARD-E2E-NO-CHEAT", "e2e-status"):
        if E2E_STATUS_LT_500_RE.search(line) or (
            E2E_STATUS_TO_BE_LT_500_RE.search(line)
            and "status" in "\n".join(scan_lines[max(0, lineno - 2) : lineno]).lower()
        ):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-E2E-NO-CHEAT",
                    message="Assertion complaisante `status < 500` interdite (règle GEMINI.md).",
                    fix_hint="Exigez le statut exact (`200`/`201`/`204` ou `< 400`, et code `401`/`403` explicite sur `@negative-authz`).",
                )
            )

    if not is_line_allowed(allowed, lineno, "GUARD-E2E-NO-CHEAT", "e2e-swallow"):
        if E2E_SAFE_CLICK_RE.search(line):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-E2E-NO-CHEAT",
                    message="Helper complaisant `_safe_click` / `safeClick` interdit en E2E (règle GEMINI.md).",
                    fix_hint="Utilisez `await expect(loc).toBeVisible(); await loc.click();` afin que tout élément absent fasse échouer le test.",
                )
            )
        elif not is_py and _line_has_ui_action_catch(scan_lines, lineno):
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-E2E-NO-CHEAT",
                    message="Avalement d'échec UI (`.click().catch` / `.isVisible().catch` / `.fill().catch`) interdit en E2E.",
                    fix_hint="Supprimez `.catch(...)` et utilisez `await expect(loc).toBeVisible()` / action fail-fast (réservez `.catch()` à `finally`/`close()`).",
                )
            )

    if not is_mocked_suite and not is_line_allowed(allowed, lineno, "GUARD-E2E-NO-CHEAT", "e2e-mock-route"):
        if E2E_PAGE_ROUTE_RE.search(line):
            window = "\n".join(scan_lines[lineno - 1 : min(len(scan_lines), lineno + 5)])
            if E2E_API_ROUTE_TARGET_RE.search(window):
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-E2E-NO-CHEAT",
                        message="`page.route(...)` interceptant/mockant une route `/api/` interdit dans une suite E2E live (zéro-mock).",
                        fix_hint="Exécutez contre le vrai backend DEV/QA sans `page.route` (ou déplacez un test unitaire mocké dans `ci-e2e-mocked/`).",
                    )
                )

    return violations


def check_guard_e2e_no_cheat(
    rel_path: str,
    content: str,
    checked_lines: set[int] | None,
    allowed: dict[int, set[str]],
) -> list[Violation]:
    if not is_e2e_file(rel_path):
        return []

    is_py = rel_path.endswith(".py")
    is_jsx = Path(rel_path).suffix.lower() in (".tsx", ".jsx")
    is_mocked_suite = is_calibrated_mock_e2e_file(rel_path)
    raw_lines = content.splitlines()
    scan_lines = (
        _strip_python_comments(content)
        if is_py
        else strip_js_comments_keep_strings(content, is_jsx=is_jsx)
    )

    violations: list[Violation] = []
    for lineno, line in enumerate(scan_lines, start=1):
        if checked_lines is not None and lineno not in checked_lines:
            continue
        violations.extend(
            _check_e2e_line(
                rel_path,
                lineno,
                line,
                raw_lines[lineno - 1],
                scan_lines,
                allowed,
                is_py=is_py,
                is_mocked_suite=is_mocked_suite,
            )
        )

    if is_py:
        reported_handlers: set[int] = set()
        for handler_ln, pass_ln in _find_python_swallowed_except_pairs(content):
            if checked_lines is not None and handler_ln not in checked_lines and pass_ln not in checked_lines:
                continue
            if (
                is_line_allowed(allowed, handler_ln, "GUARD-E2E-NO-CHEAT", "e2e-swallow")
                or is_line_allowed(allowed, pass_ln, "GUARD-E2E-NO-CHEAT", "e2e-swallow")
                or handler_ln in reported_handlers
            ):
                continue
            reported_handlers.add(handler_ln)
            violations.append(
                Violation(
                    file=rel_path,
                    line=handler_ln,
                    rule="GUARD-E2E-NO-CHEAT",
                    message="Bloc `try / except: pass` avalant silencieusement une exception interdit en E2E (règle GEMINI.md).",
                    fix_hint="Supprimez l'avalement d'exception et laissez le test échouer (réservez `try/except` aux nettoyages `finally`/`close()`).",
                )
            )

    return violations


# ---------------------------------------------------------------------------
# Guard 3 — Pre-GA SQL Discipline (`GUARD-PRE-GA-SQL`)
# ---------------------------------------------------------------------------


def _file_header_allows_pre_ga(allowed: dict[int, set[str]]) -> bool:
    for ln in range(1, 7):
        if is_line_allowed(allowed, ln, "GUARD-PRE-GA-SQL"):
            return True
    return False


def check_guard_pre_ga_sql(
    rel_path: str,
    is_added_file: bool,
    allowed: dict[int, set[str]],
    *,
    pre_ga_active: bool,
    strict: bool,
) -> list[Violation]:
    if not pre_ga_active:
        return []
    if not is_added_file and not strict:
        return []
    norm = normalize_rel(rel_path)
    if is_ignored_path(norm) or TEST_OR_FIXTURE_PATH_RE.search(norm):
        return []
    if _file_header_allows_pre_ga(allowed):
        return []

    violations: list[Violation] = []
    if norm.lower().endswith(".sql") and INCREMENTAL_MIGRATION_SQL_RE.search(norm):
        violations.append(
            Violation(
                file=norm,
                line=1,
                rule="GUARD-PRE-GA-SQL",
                message="Ajout d'une migration SQL incrémentale numérotée interdit en phase pré-GA (`OVPT_GA_RELEASED != 1`).",
                fix_hint="Éditez directement la baseline SQL unique idempotente (`schema.sql` / `001_*.sql` / `init.sql`) et réinitialisez la BDD DEV/QA.",
            )
        )
    elif BACKFILL_SCRIPT_RE.search(norm):
        violations.append(
            Violation(
                file=norm,
                line=1,
                rule="GUARD-PRE-GA-SQL",
                message="Ajout d'un script de backfill historique interdit en phase pré-GA (`OVPT_GA_RELEASED != 1`).",
                fix_hint="Discipline clean-slate pré-GA : supprimez le script backfill et repartez d'une baseline + seed propres.",
            )
        )
    return violations


# ---------------------------------------------------------------------------
# Guard 4 — No Debug Leaks (`GUARD-NO-DEBUG-LEAK`)
# ---------------------------------------------------------------------------


def _find_python_debug_call_lines(content: str) -> list[tuple[int, str]]:
    """Use Python AST to detect `breakpoint()`, `pdb.set_trace()`, `ipdb.set_trace()`, `pudb.set_trace()`."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        out: list[tuple[int, str]] = []
        for idx, raw in enumerate(content.splitlines(), start=1):
            code = raw.split("#", 1)[0]
            m = PY_DEBUG_FALLBACK_RE.search(code)
            if m:
                out.append((idx, m.group(0).rstrip("(").strip() + "()"))
        return out

    pdb_module_aliases: set[str] = {"pdb", "ipdb", "pudb"}
    pdb_class_aliases: set[str] = {"Pdb"}
    set_trace_aliases: set[str] = set()
    breakpoint_aliases: set[str] = {"breakpoint"}
    builtin_aliases: set[str] = {"builtins"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("pdb", "ipdb", "pudb"):
                    pdb_module_aliases.add(alias.asname or alias.name)
                elif alias.name == "builtins":
                    builtin_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module in ("pdb", "ipdb", "pudb"):
                for alias in node.names:
                    if alias.name == "set_trace":
                        set_trace_aliases.add(alias.asname or alias.name)
                    elif alias.name == "Pdb":
                        pdb_class_aliases.add(alias.asname or alias.name)
                    elif alias.name == "*":
                        set_trace_aliases.add("set_trace")
                        pdb_class_aliases.add("Pdb")
            elif node.module == "builtins":
                for alias in node.names:
                    if alias.name == "breakpoint":
                        breakpoint_aliases.add(alias.asname or alias.name)

    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        ln = getattr(node, "lineno", 1)
        if isinstance(fn, ast.Name):
            if fn.id in breakpoint_aliases:
                hits.append((ln, f"{fn.id}()"))
            elif fn.id in set_trace_aliases:
                hits.append((ln, f"{fn.id}()"))
        elif isinstance(fn, ast.Attribute):
            if fn.attr == "set_trace":
                if isinstance(fn.value, ast.Name) and fn.value.id in pdb_module_aliases:
                    hits.append((ln, f"{fn.value.id}.set_trace()"))
                elif isinstance(fn.value, ast.Call):
                    ctor = fn.value.func
                    if (
                        (isinstance(ctor, ast.Attribute) and ctor.attr == "Pdb" and isinstance(ctor.value, ast.Name) and ctor.value.id in pdb_module_aliases)
                        or (isinstance(ctor, ast.Name) and ctor.id in pdb_class_aliases)
                    ):
                        hits.append((ln, "Pdb().set_trace()"))
            elif fn.attr == "breakpoint" and isinstance(fn.value, ast.Name) and fn.value.id in builtin_aliases:
                hits.append((ln, f"{fn.value.id}.breakpoint()"))
    return sorted(set(hits))


def check_guard_no_debug_leak(
    rel_path: str,
    content: str,
    checked_lines: set[int] | None,
    allowed: dict[int, set[str]],
) -> list[Violation]:
    violations: list[Violation] = []

    # 1. TS/JS production files
    if is_js_prod_file(rel_path):
        first_line = content.splitlines()[0] if content else ""
        if first_line.startswith("#!") and "node" in first_line.lower():
            return []
        is_jsx = Path(rel_path).suffix.lower() in (".tsx", ".jsx")
        code_lines = strip_js_comments_and_strings(content, is_jsx=is_jsx)
        for lineno, code in enumerate(code_lines, start=1):
            if checked_lines is not None and lineno not in checked_lines:
                continue
            if not code.strip():
                continue
            if is_line_allowed(allowed, lineno, "GUARD-NO-DEBUG-LEAK", "debug-js"):
                continue
            if JS_CONSOLE_LOG_RE.search(code):
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-NO-DEBUG-LEAK",
                        message="Appel `console.log(...)` interdit dans le code TS/JS production.",
                        fix_hint="Supprimez `console.log(...)` ou utilisez le logger structuré / `console.warn` / `console.error` si pertinent.",
                    )
                )
            if JS_DEBUGGER_RE.search(code):
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-NO-DEBUG-LEAK",
                        message="Instruction `debugger;` interdite dans le code TS/JS production.",
                        fix_hint="Supprimez l'instruction `debugger;` avant le commit.",
                    )
                )

    # 2. Python production files
    if is_py_prod_file(rel_path):
        for lineno, label in _find_python_debug_call_lines(content):
            if checked_lines is not None and lineno not in checked_lines:
                continue
            if is_line_allowed(allowed, lineno, "GUARD-NO-DEBUG-LEAK", "debug-py"):
                continue
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-NO-DEBUG-LEAK",
                    message=f"Point d'arrêt debug `{label}` interdit dans le code Python production.",
                    fix_hint=f"Supprimez `{label}` avant le commit.",
                )
            )

    return violations


# ---------------------------------------------------------------------------
# Core Audit Engine
# ---------------------------------------------------------------------------


def audit_changes(
    target_files: list[str],
    added_files: set[str],
    diffs: dict[str, FileDiff],
    file_loader: Callable[[str], str | None],
    *,
    strict: bool = False,
    pre_ga_active: bool | None = None,
) -> list[Violation]:
    relevant = [normalize_rel(f) for f in target_files if is_relevant_file(f)]
    if not relevant:
        return []

    pre_ga = is_pre_ga_active(pre_ga_active)
    violations: list[Violation] = []

    for rel in relevant:
        content = file_loader(rel)
        if content is None:
            continue
        is_added = rel in added_files
        fdiff = None if strict else diffs.get(rel, FileDiff(path=rel, added_lines={}, removed_lines=[]))
        checked_lines: set[int] | None = None if strict else set(fdiff.added_lines.keys())

        allowed, invalid_escapes = parse_escape_hatches(rel, content, checked_lines)
        violations.extend(invalid_escapes)

        violations.extend(check_guard_rust_safety(rel, content, checked_lines, allowed))
        violations.extend(check_guard_e2e_no_cheat(rel, content, checked_lines, allowed))
        violations.extend(
            check_guard_pre_ga_sql(rel, is_added, allowed, pre_ga_active=pre_ga, strict=strict)
        )
        violations.extend(check_guard_no_debug_leak(rel, content, checked_lines, allowed))

    seen: set[tuple[str, int, str, str]] = set()
    unique: list[Violation] = []
    for v in violations:
        key = (v.file, v.line, v.rule, v.message)
        if key not in seen:
            seen.add(key)
            unique.append(v)
    return unique


# ---------------------------------------------------------------------------
# CLI Handlers (`pre-commit`, `pr-diff`, `check`, `replay-commit`)
# ---------------------------------------------------------------------------


def _report_violations(violations: list[Violation], *, mode: str) -> int:
    if not violations:
        return 0
    by_rule: dict[str, int] = defaultdict(int)
    for v in violations:
        by_rule[v.rule] += 1
    summary = ", ".join(f"{r}: {c}" for r, c in sorted(by_rule.items()))
    print(
        f"[OVPT Back/E2E Guard · {mode}] COMMIT BLOQUÉ — {len(violations)} violation(s) détectée(s) ({summary}) :",
        file=sys.stderr,
    )
    for v in violations[:40]:
        print(v.format_fr(), file=sys.stderr)
    if len(violations) > 40:
        print(f"  ... et {len(violations) - 40} autre(s) violation(s) masquée(s).", file=sys.stderr)
    print(
        "Aide : corrigez les points ci-dessus. Pour un cas exceptionnel légitime et auditable uniquement, "
        "ajoutez en commentaire sur la ligne (ou juste au-dessus) : `ovpt-back-guard-allow: <rule-id> <justification obligatoire>`.",
        file=sys.stderr,
    )
    return 1


def handle_pre_commit(repo_root: Path, *, strict: bool = False) -> int:
    is_nubi, is_ovpt, in_merge = _inspect_repo_git_meta(repo_root)
    if is_nubi or not is_ovpt or in_merge:
        return 0

    staged_proc = subprocess.run(
        [
            "git",
            *GIT_SAFE_CONFIG,
            "-C",
            str(repo_root),
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-color",
            "--name-status",
            "--diff-filter=ACMR",
            "-z",
        ],
        capture_output=True,
    )
    if staged_proc.returncode != 0 or not staged_proc.stdout:
        return 0

    staged_files, added_files = parse_name_status_z(staged_proc.stdout)
    relevant = [f for f in staged_files if is_relevant_file(f)]
    if not relevant:
        return 0

    diff_proc = run_git(repo_root, "diff", "--cached", "--no-ext-diff", "--no-color", "-U0", "--", *relevant)
    diffs = parse_unified_diff(diff_proc.stdout)

    batch_blobs = _batch_read_git_blobs(repo_root, [f":{p}" for p in relevant])
    cache: dict[str, str | None] = {p: batch_blobs.get(f":{p}") for p in relevant}

    def load_staged(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in cache and cache[norm] is not None:
            return cache[norm]
        p = run_git(repo_root, "show", f":{norm}")
        if p.returncode == 0:
            cache[norm] = p.stdout
            return cache[norm]
        fp = repo_root / norm
        cache[norm] = fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else None
        return cache[norm]

    violations = audit_changes(relevant, added_files, diffs, load_staged, strict=strict)
    return _report_violations(violations, mode="pre-commit")


def handle_pr_diff(
    repo_root: Path,
    base_ref: str,
    head_ref: str = "HEAD",
    *,
    pre_ga_active: bool | None = None,
    as_json: bool = False,
) -> int:
    """CI Gate G9 mode: inspect exact PR diff range `base_ref...head_ref`."""
    if is_nubi_repo(repo_root):
        if as_json:
            print(json.dumps({"ok": True, "skipped": "nubi-isolated", "count": 0, "violations": []}))
        return 0

    t0 = time.monotonic()
    ns_proc = subprocess.run(
        [
            "git",
            *GIT_SAFE_CONFIG,
            "-C",
            str(repo_root),
            "diff",
            "--no-ext-diff",
            "--no-color",
            "--name-status",
            "--diff-filter=ACMR",
            "-z",
            f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
    )
    use_triple = ns_proc.returncode == 0
    if not use_triple:
        ns_proc = subprocess.run(
            [
                "git",
                *GIT_SAFE_CONFIG,
                "-C",
                str(repo_root),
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
        )
    changed, added_files = parse_name_status_z(ns_proc.stdout)
    relevant = [f for f in changed if is_relevant_file(f)]

    if not relevant:
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        if as_json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "repo": repo_root.name,
                        "base_ref": base_ref,
                        "head_ref": head_ref,
                        "files": 0,
                        "elapsed_ms": elapsed_ms,
                        "count": 0,
                        "violations": [],
                    }
                )
            )
        return 0

    diff_args = [f"{base_ref}...{head_ref}"] if use_triple else [base_ref, head_ref]
    diff_proc = run_git(repo_root, "diff", "--no-ext-diff", "--no-color", "-U0", *diff_args, "--", *relevant)
    diffs = parse_unified_diff(diff_proc.stdout)

    batch = _batch_read_git_blobs(repo_root, [f"{head_ref}:{p}" for p in relevant])
    cache: dict[str, str | None] = {p: batch.get(f"{head_ref}:{p}") for p in relevant}

    def load_at_head(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in cache:
            return cache[norm]
        p = run_git(repo_root, "show", f"{head_ref}:{norm}")
        cache[norm] = p.stdout if p.returncode == 0 else None
        return cache[norm]

    violations = audit_changes(
        relevant,
        added_files,
        diffs,
        load_at_head,
        strict=False,
        pre_ga_active=pre_ga_active,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    if as_json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "repo": repo_root.name,
                    "base_ref": base_ref,
                    "head_ref": head_ref,
                    "files": len(relevant),
                    "elapsed_ms": elapsed_ms,
                    "count": len(violations),
                    "violations": [v.__dict__ for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not violations else 1
    return _report_violations(violations, mode=f"pr-diff:{base_ref[:8]}..{head_ref[:8]}")


def handle_check(
    repo_root: Path,
    files: list[str] | None,
    *,
    strict: bool = True,
    pre_ga_active: bool | None = None,
    as_json: bool = False,
) -> int:
    if is_nubi_repo(repo_root):
        if as_json:
            print(json.dumps({"ok": True, "skipped": "nubi-isolated", "count": 0, "violations": []}))
        return 0

    if files:
        target_files = [normalize_rel(f) for f in files]
    else:
        proc = run_git(repo_root, "ls-files")
        if proc.returncode == 0 and proc.stdout.strip():
            target_files = [normalize_rel(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        else:
            target_files = [
                normalize_rel(p.relative_to(repo_root).as_posix())
                for p in repo_root.rglob("*")
                if p.is_file() and not is_ignored_path(p.relative_to(repo_root).as_posix())
            ]

    cache: dict[str, str | None] = {}

    def load_disk(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in cache:
            return cache[norm]
        fp = repo_root / norm
        cache[norm] = fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else None
        return cache[norm]

    violations = audit_changes(
        target_files,
        set(target_files) if strict else set(),
        {},
        load_disk,
        strict=strict,
        pre_ga_active=pre_ga_active,
    )
    if as_json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "repo": repo_root.name,
                    "count": len(violations),
                    "violations": [v.__dict__ for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not violations else 1
    return _report_violations(violations, mode="check")


def handle_replay_commit(repo_root: Path, sha: str, *, as_json: bool = False) -> int:
    """Read-only simulation of pre-commit ratchet guard on a historical commit `sha`."""
    if is_nubi_repo(repo_root):
        return 0
    t0 = time.monotonic()
    has_parent = run_git(repo_root, "rev-parse", "--verify", f"{sha}^").returncode == 0
    if has_parent:
        ns_proc = subprocess.run(
            [
                "git",
                *GIT_SAFE_CONFIG,
                "-C",
                str(repo_root),
                "diff",
                "--no-ext-diff",
                "--no-color",
                "--name-status",
                "--diff-filter=ACMR",
                "-z",
                f"{sha}^",
                sha,
            ],
            capture_output=True,
        )
    else:
        ns_proc = subprocess.run(
            [
                "git",
                *GIT_SAFE_CONFIG,
                "-C",
                str(repo_root),
                "diff-tree",
                "--no-commit-id",
                "--name-status",
                "-r",
                "--diff-filter=ACMR",
                "-z",
                sha,
            ],
            capture_output=True,
        )
    changed, added_files = parse_name_status_z(ns_proc.stdout)
    relevant = [f for f in changed if is_relevant_file(f)]
    if not relevant:
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        if as_json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "repo": repo_root.name,
                        "sha": sha,
                        "files": 0,
                        "elapsed_ms": elapsed_ms,
                        "count": 0,
                        "violations": [],
                    }
                )
            )
        return 0

    if has_parent:
        diff_proc = run_git(repo_root, "diff", "--no-ext-diff", "--no-color", "-U0", f"{sha}^", sha, "--", *relevant)
    else:
        diff_proc = run_git(repo_root, "show", "--no-ext-diff", "--no-color", "--format=", "-U0", sha, "--", *relevant)
    diffs = parse_unified_diff(diff_proc.stdout)

    batch = _batch_read_git_blobs(repo_root, [f"{sha}:{p}" for p in relevant])
    cache: dict[str, str | None] = {p: batch.get(f"{sha}:{p}") for p in relevant}

    def load_at_sha(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in cache:
            return cache[norm]
        p = run_git(repo_root, "show", f"{sha}:{norm}")
        cache[norm] = p.stdout if p.returncode == 0 else None
        return cache[norm]

    violations = audit_changes(relevant, added_files, diffs, load_at_sha, strict=False)
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    if as_json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "repo": repo_root.name,
                    "sha": sha,
                    "files": len(relevant),
                    "elapsed_ms": elapsed_ms,
                    "count": len(violations),
                    "violations": [v.__dict__ for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not violations else 1
    return _report_violations(violations, mode=f"replay:{sha[:8]}")


def _parse_opt_bool(raw: str | None) -> bool | None:
    if raw is None or raw == "":
        return None
    return raw.strip().lower() in ("1", "true", "yes", "on")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="OVPT Global Backend & E2E Static Pre-Commit & CI Mirror Guard (M331)")
    sub = p.add_subparsers(dest="command", required=True)

    pc = sub.add_parser("pre-commit", help="Run staged-diff ratchet guard (default git hook mode)")
    pc.add_argument("--strict", action="store_true", help="Audit full contents of staged relevant files")
    pc.add_argument("--repo-root", default=None)

    pd = sub.add_parser("pr-diff", help="Run PR diff ratchet guard between base-ref and head-ref (CI Gate G9)")
    pd.add_argument("--base-ref", required=True)
    pd.add_argument("--head-ref", default="HEAD")
    pd.add_argument("--repo-root", default=None)
    pd.add_argument("--pre-ga-clean-slate", default=None)
    pd.add_argument("--json", action="store_true")

    ck = sub.add_parser("check", help="Run full-file static audit")
    ck.add_argument("--strict", action=argparse.BooleanOptionalAction, default=True)
    ck.add_argument("--files", nargs="*", default=None)
    ck.add_argument("--repo-root", default=None)
    ck.add_argument("--pre-ga-clean-slate", default=None)
    ck.add_argument("--json", action="store_true")

    rp = sub.add_parser("replay-commit", help="Read-only pre-commit ratchet replay on a historical commit SHA")
    rp.add_argument("sha", help="Commit SHA to replay")
    rp.add_argument("--repo-root", default=None)
    rp.add_argument("--json", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    repo_root = resolve_repo_root(getattr(args, "repo_root", None))
    if repo_root is None:
        return 0

    if args.command == "pre-commit":
        return handle_pre_commit(repo_root, strict=args.strict)
    if args.command == "pr-diff":
        return handle_pr_diff(
            repo_root,
            args.base_ref,
            args.head_ref,
            pre_ga_active=_parse_opt_bool(args.pre_ga_clean_slate),
            as_json=args.json,
        )
    if args.command == "check":
        return handle_check(
            repo_root,
            args.files,
            strict=args.strict,
            pre_ga_active=_parse_opt_bool(args.pre_ga_clean_slate),
            as_json=args.json,
        )
    if args.command == "replay-commit":
        return handle_replay_commit(repo_root, args.sha, as_json=args.json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
