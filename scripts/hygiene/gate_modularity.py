"""G6 (Modularity, Complexity, Anti-God-Files > 800 lines, Fat Functions > 120 lines & Diff Duplication)."""

from __future__ import annotations

import ast
import hashlib
import re
import warnings

from .models import GateResult, RepoContext, is_generated_path, is_skipped_path, is_test_path

SOURCE_EXTS = (".rs", ".ts", ".tsx", ".js", ".jsx", ".py")
MAX_FILE_LINES = 800
MAX_FUNC_LINES = 120
DUP_WINDOW = 16

RUST_FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
TS_FN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
    r"|^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=>\s*\{"
)


def _python_functions(text: str) -> list[tuple[str, int, int]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text)
    except SyntaxError:
        return []
    out: list[tuple[str, int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start)
            if start and end:
                out.append((node.name, start, end - start + 1))
    return out


def _strip_line_strings_and_comments(line: str) -> str:
    """Quick single-line scrubber so braces inside strings/comments don't skew span counting."""
    out: list[str] = []
    in_s: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_s is None:
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                break
            if ch in ('"', "'", "`"):
                in_s = ch
            else:
                out.append(ch)
        else:
            if ch == "\\" and i + 1 < n:
                i += 1
            elif ch == in_s:
                in_s = None
        i += 1
    return "".join(out)


def _brace_functions(lines: list[str], fn_re: re.Pattern[str], skip_cfg_test: bool = False) -> list[tuple[str, int, int]]:
    """Measure function line spans for Rust / TS / JS using brace depth."""
    out: list[tuple[str, int, int]] = []
    n = len(lines)
    i = 0
    cfg_test_pending = False
    while i < n:
        raw = lines[i]
        if skip_cfg_test and re.search(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]", raw):
            cfg_test_pending = True
            i += 1
            continue
        if cfg_test_pending:
            if "{" in raw:
                depth = raw.count("{") - raw.count("}")
                i += 1
                while i < n and depth > 0:
                    cleaned = _strip_line_strings_and_comments(lines[i])
                    depth += cleaned.count("{") - cleaned.count("}")
                    i += 1
                cfg_test_pending = False
                continue
            if raw.strip().endswith(";"):
                cfg_test_pending = False
        m = fn_re.search(raw)
        if not m:
            i += 1
            continue
        name = next((g for g in m.groups() if g), "anonymous")
        start = i + 1
        # Advance to opening brace (within 15 lines max for multiline signatures)
        j = i
        opened = False
        depth = 0
        while j < min(n, i + 15):
            cleaned = _strip_line_strings_and_comments(lines[j])
            if "{" in cleaned:
                depth += cleaned.count("{") - cleaned.count("}")
                opened = True
                break
            if ";" in cleaned and j > i:
                break
            j += 1
        if not opened:
            i += 1
            continue
        end_idx = j
        while end_idx + 1 < n and depth > 0:
            end_idx += 1
            cleaned = _strip_line_strings_and_comments(lines[end_idx])
            depth += cleaned.count("{") - cleaned.count("}")
        span = (end_idx + 1) - start + 1
        out.append((name, start, span))
        i = j + 1
    return out


def _detect_diff_duplication(ctx: RepoContext, res: GateResult) -> int:
    """Alert when identical blocks of >= DUP_WINDOW normalized added lines repeat inside PR diff."""
    if ctx.mode != "pr-diff":
        return 0
    seen: dict[str, tuple[str, int]] = {}
    reported_keys: set[str] = set()
    dup_alerts = 0
    for rel, lmap in sorted(ctx.added_lines.items()):
        if is_skipped_path(rel) or is_test_path(rel) or is_generated_path(rel) or not rel.endswith(SOURCE_EXTS):
            continue
        norm_lines: list[tuple[int, str]] = []
        for lineno, text in sorted(lmap.items()):
            s = re.sub(r"\s+", " ", text.strip())
            if not s or s.startswith(("//", "#", "/*", "*", "import ", "use ", "from ")):
                continue
            norm_lines.append((lineno, s))
        if len(norm_lines) < DUP_WINDOW:
            continue
        for idx in range(0, len(norm_lines) - DUP_WINDOW + 1):
            window = "\n".join(x[1] for x in norm_lines[idx : idx + DUP_WINDOW])
            digest = hashlib.sha256(window.encode("utf-8")).hexdigest()[:16]
            line_start = norm_lines[idx][0]
            if digest in seen:
                prev_file, prev_line = seen[digest]
                if (prev_file != rel or abs(line_start - prev_line) >= DUP_WINDOW) and digest not in reported_keys:
                    reported_keys.add(digest)
                    dup_alerts += 1
                    res.add(
                        "diff-massive-duplication",
                        "warning",
                        rel,
                        f"Duplication massive (>={DUP_WINDOW} lignes normalisées) identique à {prev_file}:{prev_line} — factoriser",
                        line_start,
                    )
            else:
                seen[digest] = (rel, line_start)
    return dup_alerts


def run_g6_modularity(ctx: RepoContext) -> GateResult:
    res = GateResult("G6", "Modularité, Complexité & Anti-God-Files")
    all_sources = [
        f for f in ctx.tracked_files
        if f.endswith(SOURCE_EXTS) and not is_skipped_path(f) and not is_test_path(f) and not is_generated_path(f)
    ]

    god_files_total = 0
    fat_funcs_total = 0
    new_god_files = 0
    new_fat_funcs = 0

    for rel in all_sources:
        text = ctx.read_text(rel)
        if text is None:
            continue
        lines = text.splitlines()
        line_count = len(lines)
        if line_count > MAX_FILE_LINES:
            god_files_total += 1
            if ctx.mode == "pr-diff":
                if rel in ctx.added_files:
                    new_god_files += 1
                    res.add(
                        "god-file-new",
                        "error",
                        rel,
                        f"Nouveau fichier source de {line_count} lignes (> {MAX_FILE_LINES}) — découper en modules cohérents",
                        1,
                    )
                elif rel in ctx.modified_files and len(ctx.added_lines.get(rel, {})) > 20:
                    res.add(
                        "god-file-growing",
                        "error" if ctx.strict_ratchet else "warning",
                        rel,
                        f"Fichier déjà > {MAX_FILE_LINES} lignes ({line_count} lignes) enrichi dans cette PR — envisager un découpage",
                        1,
                    )
            elif ctx.mode == "full":
                res.add("god-file-stock", "warning", rel, f"God file > {MAX_FILE_LINES} lignes ({line_count} lignes)", 1)

        if ctx.mode == "pr-diff" and rel not in ctx.changed_files:
            continue

        if rel.endswith(".py"):
            funcs = _python_functions(text)
        elif rel.endswith(".rs"):
            funcs = _brace_functions(lines, RUST_FN_RE, skip_cfg_test=True)
        else:
            funcs = _brace_functions(lines, TS_FN_RE, skip_cfg_test=False)

        diff_lines = ctx.added_lines.get(rel, {})
        for fname, start_line, span in funcs:
            if span <= MAX_FUNC_LINES:
                continue
            fat_funcs_total += 1
            if ctx.mode == "pr-diff":
                if rel in ctx.added_files or start_line in diff_lines:
                    new_fat_funcs += 1
                    res.add(
                        "fat-function-new",
                        "error",
                        rel,
                        f"Nouvelle fonction `{fname}` de {span} lignes (> {MAX_FUNC_LINES}) — extraire des sous-fonctions",
                        start_line,
                    )

    dup_alerts = _detect_diff_duplication(ctx, res)
    res.metrics = {
        "source_files_scanned": len(all_sources),
        "god_files_gt_800": god_files_total,
        "new_god_files": new_god_files,
        "fat_functions_gt_120": fat_funcs_total,
        "new_fat_functions": new_fat_funcs,
        "diff_duplication_alerts": dup_alerts,
    }
    return res.finalize()
