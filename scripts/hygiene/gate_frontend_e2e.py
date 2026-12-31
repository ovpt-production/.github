"""G2 (Frontend TS/TSX dead code, i18n parity, import graph & GEMINI.md E2E anti-complacency)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import (
    GateResult,
    RepoContext,
    has_allow_comment,
    is_e2e_path,
    is_generated_path,
    is_skipped_path,
    is_test_path,
)

TS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs")
IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|require\(\s*['"]([^'"]+)['"]\s*\)"""
)
LOCALE_TERNARY_RE = re.compile(
    r"""\b(?:locale|lang|language|i18n\.language)\s*[!=]==?\s*['"](?:fr|en)['"]\s*\?"""
)
I18N_INFRA_RE = re.compile(r"(?:i18n|locale|language|translator)", re.IGNORECASE)

E2E_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "e2e-status-lt-500",
        re.compile(r"\bstatus(?:\(\)|_code)?\s*<\s*500\b"),
        "Assertion complaisante `status < 500` interdite (GEMINI.md) — exiger le code HTTP exact (< 400 ou négatif @negative-authz)",
    ),
    (
        "e2e-safe-click",
        re.compile(r"\b_?safe_?click\b|\bsafeClick\b"),
        "Helper `_safe_click` / `safeClick` interdit (GEMINI.md) — un élément manquant doit faire échouer le test",
    ),
    (
        "e2e-click-catch",
        re.compile(r"\.click\([^)]*\)\s*\.catch\s*\("),
        "`.click().catch(...)` interdit (GEMINI.md) — ne jamais avaler un clic raté",
    ),
    (
        "e2e-isvisible-catch",
        re.compile(r"\.isVisible\([^)]*\)\s*\.catch\s*\("),
        "`.isVisible().catch(...)` interdit (GEMINI.md) — utiliser `await expect(loc).toBeVisible()`",
    ),
    (
        "e2e-skip-submit",
        re.compile(r"without submitting|skipping submit|dry[- ]?run submit", re.IGNORECASE),
        "Simulation sans soumission réelle interdite en E2E (GEMINI.md)",
    ),
)

IMPLICIT_NPM_DEPS: frozenset[str] = frozenset({
    "react",
    "react-dom",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "typescript",
    "vite",
    "tslib",
    "core-js",
    "regenerator-runtime",
    "next",
    "sharp",
    "browserslist",
})


def _flatten_json_keys(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                keys.update(_flatten_json_keys(v, full))
            else:
                keys.add(full)
    return keys


def _check_e2e_anti_complacency(ctx: RepoContext, res: GateResult) -> int:
    """Enforce GEMINI.md E2E anti-complacency rules across all *.spec.* / e2e* files."""
    hits = 0
    files = sorted(ctx.changed_files) if ctx.mode == "pr-diff" else ctx.tracked_files
    for rel in files:
        if is_skipped_path(rel) or not is_e2e_path(rel):
            continue
        if rel.endswith(("test_code_quality_hygiene_gate.py", "gate_frontend_e2e.py")):
            continue
        text = ctx.read_text(rel)
        if text is None:
            continue
        lines = text.splitlines()
        diff_lines = ctx.added_lines.get(rel, {})
        for lineno, line in enumerate(lines, start=1):
            if ctx.mode == "pr-diff" and rel not in ctx.added_files and lineno not in diff_lines:
                continue
            prev_block = "\n".join(lines[max(0, lineno - 3) : lineno])
            for rule_id, pat, msg in E2E_FORBIDDEN_PATTERNS:
                if not pat.search(line):
                    continue
                if rule_id == "e2e-status-lt-500" and "@negative-authz" in prev_block:
                    continue
                hits += 1
                sev = "error" if (ctx.mode == "pr-diff" or ctx.strict_ratchet) else "warning"
                res.add(rule_id, sev, rel, msg, lineno)
    return hits


def _check_ts_suppressions_and_locale(ctx: RepoContext, res: GateResult) -> dict[str, int]:
    counts = {"ts_suppressions": 0, "as_any": 0, "locale_ternaries": 0}
    files = sorted(ctx.changed_files) if ctx.mode == "pr-diff" else ctx.tracked_files
    for rel in files:
        if is_skipped_path(rel) or is_generated_path(rel) or not rel.endswith(TS_EXTS):
            continue
        text = ctx.read_text(rel)
        if text is None:
            continue
        lines = text.splitlines()
        diff_lines = ctx.added_lines.get(rel, {})
        is_test = is_test_path(rel)
        for lineno, line in enumerate(lines, start=1):
            if ctx.mode == "pr-diff" and rel not in ctx.added_files and lineno not in diff_lines:
                continue
            sev = "error" if (ctx.mode == "pr-diff" or ctx.strict_ratchet) else "warning"
            if "@ts-nocheck" in line:
                counts["ts_suppressions"] += 1
                res.add("ts-nocheck", sev, rel, "`@ts-nocheck` interdit", lineno)
            elif "@ts-ignore" in line and not has_allow_comment(lines, lineno - 1):
                counts["ts_suppressions"] += 1
                res.add("ts-ignore", sev, rel, "`@ts-ignore` interdit sans `// ALLOW(reason): ...`", lineno)
            elif "eslint-disable" in line and "--" not in line and not has_allow_comment(lines, lineno - 1):
                counts["ts_suppressions"] += 1
                res.add("eslint-disable-no-reason", sev, rel, "`eslint-disable` sans motif (`-- raison` ou `ALLOW(reason)`)", lineno)

            if not is_test and re.search(r"\bas\s+any\b", line) and not has_allow_comment(lines, lineno - 1):
                counts["as_any"] += 1
                res.add("ts-as-any", sev, rel, "`as any` non justifié dans code applicatif (ajouter `// ALLOW(reason): ...` ou typer)", lineno)

            if not is_test and not I18N_INFRA_RE.search(rel) and LOCALE_TERNARY_RE.search(line):
                counts["locale_ternaries"] += 1
                res.add("i18n-locale-ternary", sev, rel, "Ternaire `locale === 'fr'` interdit — utiliser les dictionnaires i18n `fr.json`/`en.json`", lineno)
    return counts


def _check_i18n_pairs(ctx: RepoContext, res: GateResult) -> dict[str, int]:
    """Enforce strict key parity between sibling fr.json and en.json + detect orphan keys."""
    pairs: list[tuple[str, str]] = []
    tracked_set = set(ctx.tracked_files)
    for rel in ctx.tracked_files:
        if is_skipped_path(rel) or not rel.endswith("/fr.json") and rel != "fr.json":
            continue
        en_rel = rel[:-7] + "en.json"
        if en_rel in tracked_set:
            pairs.append((rel, en_rel))

    parity_errors = 0
    orphan_keys_total = 0

    # Extract quoted tokens and property leaves once (O(N)) for fast O(1) orphan key lookup
    quoted_tokens: set[str] = set()
    dot_leaves: set[str] = set()
    dyn_prefixes: set[str] = set()
    if pairs:
        code_corpus_parts: list[str] = []
        for rel in ctx.tracked_files:
            if not is_skipped_path(rel) and rel.endswith(TS_EXTS):
                txt = ctx.read_text(rel)
                if txt:
                    code_corpus_parts.append(txt)
        code_corpus = "\n".join(code_corpus_parts)
        quoted_tokens = set(re.findall(r"""['"`]([A-Za-z0-9_.-]{2,120})['"`]""", code_corpus))
        dot_leaves = set(re.findall(r"""\.([A-Za-z0-9_-]{2,80})\b""", code_corpus))
        dyn_prefixes = set(re.findall(r"""t\(\s*`([A-Za-z0-9_.-]+)\$\{""", code_corpus))

    for fr_rel, en_rel in pairs:
        fr_txt = ctx.read_text(fr_rel)
        en_txt = ctx.read_text(en_rel)
        if fr_txt is None or en_txt is None:
            continue
        try:
            fr_keys = _flatten_json_keys(json.loads(fr_txt))
            en_keys = _flatten_json_keys(json.loads(en_txt))
        except json.JSONDecodeError as exc:
            parity_errors += 1
            res.add("i18n-invalid-json", "error", fr_rel, f"JSON i18n invalide: {exc}")
            continue

        missing_en = sorted(fr_keys - en_keys)
        missing_fr = sorted(en_keys - fr_keys)
        if missing_en:
            parity_errors += len(missing_en)
            res.add("i18n-parity", "error", en_rel, f"{len(missing_en)} clé(s) présentes dans fr.json mais absentes de en.json: {', '.join(missing_en[:5])}")
        if missing_fr:
            parity_errors += len(missing_fr)
            res.add("i18n-parity", "error", fr_rel, f"{len(missing_fr)} clé(s) présentes dans en.json mais absentes de fr.json: {', '.join(missing_fr[:5])}")

        orphans: list[str] = []
        for key in sorted(fr_keys & en_keys):
            if any(key.startswith(pref) for pref in dyn_prefixes):
                continue
            leaf = key.rsplit(".", 1)[-1]
            if key in quoted_tokens or leaf in dot_leaves:
                continue
            orphans.append(key)
        orphan_keys_total += len(orphans)
        if orphans:
            if ctx.mode == "pr-diff" and (fr_rel in ctx.changed_files or en_rel in ctx.changed_files):
                added_txt = "\n".join(ctx.added_lines.get(fr_rel, {}).values())
                newly_orphaned = [k for k in orphans if f'"{k.rsplit(".", 1)[-1]}"' in added_txt]
                if newly_orphaned:
                    res.add("i18n-orphan-key", "error", fr_rel, f"Nouvelle(s) clé(s) i18n orpheline(s) non référencée(s): {', '.join(newly_orphaned[:5])}")
            elif ctx.mode == "full":
                res.add("i18n-orphan-key", "warning", fr_rel, f"{len(orphans)} clé(s) i18n potentiellement orpheline(s) (ex. {', '.join(orphans[:5])})")

    return {"i18n_pairs": len(pairs), "i18n_parity_errors": parity_errors, "i18n_orphan_keys": orphan_keys_total}


def _resolve_relative_import(importer: str, spec: str, src_root: Path, all_files: set[str]) -> str | None:
    base_dir = Path(importer).parent
    if spec.startswith("@/"):
        cand_base = src_root / spec[2:]
    elif spec.startswith("."):
        cand_base = Path((base_dir / spec).as_posix())
        # Normalize .. segments safely
        parts: list[str] = []
        for part in cand_base.parts:
            if part in ("", "."):
                continue
            if part == ".." and parts:
                parts.pop()
            else:
                parts.append(part)
        cand_base = Path(*parts) if parts else Path(".")
    else:
        return None

    raw = cand_base.as_posix()
    candidates = [raw]
    for ext in TS_EXTS + (".css", ".scss", ".svg", ".json"):
        candidates.append(raw + ext)
        candidates.append(f"{raw}/index{ext}")
    if raw.endswith(".js"):
        stem = raw[:-3]
        candidates.extend([stem + ".ts", stem + ".tsx"])
    for c in candidates:
        if c in all_files:
            return c
    return None


def _check_frontend_graph_and_deps(ctx: RepoContext, res: GateResult) -> dict[str, int]:
    """Check orphan TS/TSX source files & unused package.json dependencies."""
    orphan_files = 0
    unused_npm_deps = 0
    all_files = set(ctx.tracked_files)

    pkg_files = [f for f in ctx.tracked_files if (f == "package.json" or f.endswith("/package.json")) and not is_skipped_path(f)]
    for pkg_rel in pkg_files:
        pkg_dir = Path(pkg_rel).parent
        src_dir = (pkg_dir / "src") if str(pkg_dir) != "." else Path("src")
        src_prefix = src_dir.as_posix().rstrip("/") + "/"
        src_files = [
            f for f in ctx.tracked_files
            if f.startswith(src_prefix) and f.endswith(TS_EXTS) and not is_test_path(f) and not is_generated_path(f)
        ]
        if not src_files:
            continue

        imported_targets: set[str] = set()
        imported_pkgs: set[str] = set()
        scan_scope = [
            f for f in ctx.tracked_files
            if (f.startswith((pkg_dir.as_posix() + "/") if str(pkg_dir) != "." else ""))
            and f.endswith(TS_EXTS + (".html", ".css", ".cjs"))
            and not is_skipped_path(f)
        ]
        for rel in scan_scope:
            txt = ctx.read_text(rel)
            if not txt:
                continue
            for m in IMPORT_RE.finditer(txt):
                spec = m.group(1) or m.group(2) or m.group(3) or ""
                if not spec:
                    continue
                if spec.startswith((".", "@/")):
                    resolved = _resolve_relative_import(rel, spec, src_dir, all_files)
                    if resolved:
                        imported_targets.add(resolved)
                else:
                    parts = spec.split("/")
                    pkg_name = "/".join(parts[:2]) if spec.startswith("@") and len(parts) >= 2 else parts[0]
                    imported_pkgs.add(pkg_name)
            # Also catch index.html script src="/src/main.tsx"
            if rel.endswith(".html"):
                for m in re.finditer(r'src=["\']/?([^"\']+)["\']', txt):
                    cand = (pkg_dir / m.group(1)).as_posix() if str(pkg_dir) != "." else m.group(1)
                    if cand in all_files:
                        imported_targets.add(cand)

        entry_re = re.compile(r"(?:^|/)(?:main|index|app|App|vite-env|env|setup|routes?|router|sw|worker)\.[^/]+$")
        for sf in src_files:
            if sf in imported_targets or entry_re.search(sf) or "/pages/" in sf or "/routes/" in sf or "/app/" in sf:
                continue
            orphan_files += 1
            if ctx.mode == "pr-diff" and sf in ctx.added_files:
                res.add("frontend-orphan-file", "error", sf, "Nouveau fichier frontend non importé (code mort)")
            elif ctx.mode == "full":
                res.add("frontend-orphan-file", "warning", sf, "Fichier frontend non référencé dans le graphe d'imports statique")

        pkg_txt = ctx.read_text(pkg_rel)
        if not pkg_txt:
            continue
        try:
            pkg_json = json.loads(pkg_txt)
        except json.JSONDecodeError:
            continue
        deps = pkg_json.get("dependencies") or {}
        scripts_blob = json.dumps(pkg_json.get("scripts") or {})
        added_pkg_blob = "\n".join(ctx.added_lines.get(pkg_rel, {}).values())
        for dep_name in sorted(deps.keys()):
            if dep_name in IMPLICIT_NPM_DEPS or dep_name.startswith(("@types/", "@fontsource/", "@tailwindcss/")):
                continue
            if dep_name in imported_pkgs or dep_name in scripts_blob:
                continue
            unused_npm_deps += 1
            if ctx.mode == "pr-diff" and pkg_rel in ctx.changed_files and f'"{dep_name}"' in added_pkg_blob:
                res.add("frontend-unused-dep", "error", pkg_rel, f"Nouvelle dépendance npm inutilisée dans `dependencies`: `{dep_name}`")
            elif ctx.mode == "full":
                res.add("frontend-unused-dep", "warning", pkg_rel, f"Dépendance npm non détectée dans les imports statiques: `{dep_name}`")

    return {"orphan_frontend_files": orphan_files, "unused_npm_deps": unused_npm_deps}


def run_g2_frontend_e2e(ctx: RepoContext, enabled: bool) -> GateResult:
    res = GateResult("G2", "Zéro Code Mort Front & Anti-Complaisance E2E")
    e2e_hits = _check_e2e_anti_complacency(ctx, res)
    if not enabled:
        res.metrics = {"e2e_anti_complacency_violations": e2e_hits, "frontend_enabled": False}
        if e2e_hits == 0:
            res.status = "PASS"
        return res.finalize()

    sup = _check_ts_suppressions_and_locale(ctx, res)
    i18n = _check_i18n_pairs(ctx, res)
    graph = _check_frontend_graph_and_deps(ctx, res)
    res.metrics = {
        "frontend_enabled": True,
        "e2e_anti_complacency_violations": e2e_hits,
        **sup,
        **i18n,
        **graph,
    }
    return res.finalize()
