"""G4 (Pre-GA Clean-Slate SQL discipline) and G5 (Zero Legacy/History + OSS Quick Start)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from .models import GateResult, RepoContext, is_skipped_path, is_test_path

NUMBERED_MIGRATION_RE = re.compile(
    r"(?:^|/)migrations/(?:[^/]+/)*(?:0*(?:[2-9]|[1-9][0-9]+)[_-][^/]*\.sql|V(?:[2-9]|[1-9][0-9]+)__[^/]*\.sql)$",
    re.IGNORECASE,
)
ANY_MIGRATION_RE = re.compile(r"(?:^|/)migrations/(?:[^/]+/)*[^/]+\.sql$", re.IGNORECASE)
BACKFILL_FILE_RE = re.compile(r"(?:^|/)[^/]*backfill[^/]*\.(?:sql|py|rs|sh|ts|js)$", re.IGNORECASE)
ALTER_COMPAT_RE = re.compile(
    r"\bALTER\s+TABLE\b(?![^\n;]*(?:ENABLE\s+ROW\s+LEVEL\s+SECURITY|FORCE\s+ROW\s+LEVEL\s+SECURITY|OWNER\s+TO|NO\s+FORCE\s+ROW))",
    re.IGNORECASE,
)

FORBIDDEN_HEAVY_RE = re.compile(
    r"\.(?:docx|mp4|mov|avi|mkv|webm)$"
    r"|(?:^|/)pass[0-9]+/"
    r"|(?:^|/)docs/evidence/"
    r"|(?:^|/)audit-evidence/"
    r"|(?:^|/)worktrees/",
    re.IGNORECASE,
)
IMAGE_EXT_RE = re.compile(r"\.(?:png|jpe?g|webp)$", re.IGNORECASE)
ALLOWED_IMAGE_DIR_RE = re.compile(
    r"(?:^|/)(?:assets|public|static|icons|logos|images|img|brand|media|src-tauri/icons)/",
    re.IGNORECASE,
)

SECRET_EXAMPLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai-key", re.compile(r"\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{20,}")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

README_MAKE_RE = re.compile(r"(?:^|[\s`$|&;(])make\s+([a-zA-Z0-9][a-zA-Z0-9_.-]*)")
MAKE_TARGET_RE = re.compile(r"^([a-zA-Z0-9][a-zA-Z0-9_.-]*)\s*:(?!=)")
IGNORE_MAKE_WORDS = frozenset({
    "sure", "it", "the", "a", "an", "your", "this", "that", "changes",
    "requests", "all", "clean", "install", "sense", "use", "up",
})


def run_g4_pre_ga_sql(ctx: RepoContext, enabled: bool) -> GateResult:
    res = GateResult("G4", "Discipline BDD Pré-GA (PRE_GA_CLEAN_SLATE)")
    if not enabled:
        res.status = "SKIPPED"
        res.metrics = {"pre_ga_clean_slate": ctx.pre_ga_clean_slate, "migrations_count": 0}
        return res

    all_migrations = [
        f for f in ctx.tracked_files
        if ANY_MIGRATION_RE.search(f) and not is_skipped_path(f) and not is_test_path(f)
    ]
    if not ctx.pre_ga_clean_slate:
        res.status = "SKIPPED"
        res.metrics = {"pre_ga_clean_slate": False, "migrations_count": len(all_migrations)}
        return res

    numbered_added = 0
    backfill_added = 0
    alter_compat_hits = 0

    if ctx.mode == "pr-diff":
        for rel in sorted(ctx.added_files):
            if is_skipped_path(rel) or is_test_path(rel):
                continue
            if NUMBERED_MIGRATION_RE.search(rel):
                numbered_added += 1
                res.add(
                    "pre-ga-incremental-migration",
                    "error",
                    rel,
                    "PRE_GA_CLEAN_SLATE=true: ajout d'une migration incrémentale numérotée interdit — éditer la baseline idempotente unique",
                )
            if BACKFILL_FILE_RE.search(rel):
                backfill_added += 1
                res.add(
                    "pre-ga-backfill-script",
                    "error",
                    rel,
                    "PRE_GA_CLEAN_SLATE=true: ajout d'un script backfill historique interdit avant GA",
                )
        for rel in sorted(ctx.changed_files):
            if is_skipped_path(rel) or is_test_path(rel) or not rel.endswith(".sql"):
                continue
            for lineno, line in sorted(ctx.added_lines.get(rel, {}).items()):
                if line.lstrip().startswith("--"):
                    continue
                if ALTER_COMPAT_RE.search(line):
                    alter_compat_hits += 1
                    res.add(
                        "pre-ga-alter-table",
                        "error",
                        rel,
                        "PRE_GA_CLEAN_SLATE=true: `ALTER TABLE` de rétrocompatibilité interdit — modifier directement `CREATE TABLE` dans la baseline",
                        lineno,
                    )
    else:
        incremental_existing = [f for f in all_migrations if NUMBERED_MIGRATION_RE.search(f)]
        if incremental_existing:
            res.add(
                "pre-ga-existing-incremental-migrations",
                "error" if ctx.strict_ratchet else "warning",
                incremental_existing[0],
                f"{len(incremental_existing)} fichier(s) de migration incrémentale numérotée présent(s) sous migrations/",
            )

    res.metrics = {
        "pre_ga_clean_slate": True,
        "migrations_count": len(all_migrations),
        "incremental_migrations_added": numbered_added,
        "backfill_scripts_added": backfill_added,
        "alter_compat_hits": alter_compat_hits,
    }
    return res.finalize()


def _parse_makefile_targets(makefile_text: str) -> set[str]:
    targets: set[str] = set()
    for raw in makefile_text.splitlines():
        m = MAKE_TARGET_RE.match(raw)
        if m:
            targets.add(m.group(1))
    return targets


def _extract_readme_make_targets(readme_text: str) -> set[str]:
    """Extract documented `make <target>` commands from code fences and inline backticks."""
    targets: set[str] = set()
    in_fence = False
    for raw in readme_text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        segments = [raw] if in_fence else re.findall(r"`([^`]+)`", raw)
        for seg in segments:
            for m in README_MAKE_RE.finditer(seg):
                cand = m.group(1)
                if cand.startswith("-") or "=" in cand or cand.startswith("<") or cand.startswith("$"):
                    continue
                if cand.lower() in IGNORE_MAKE_WORDS:
                    continue
                targets.add(cand)
    return targets


def _check_oss_quickstart(ctx: RepoContext, res: GateResult) -> dict[str, object]:
    """Positive gate protecting Open-Source Quick Start on ai-guard & Unleash."""
    errors_before = sum(1 for f in res.findings if f.severity == "error")
    readme = ctx.read_text("README.md")
    makefile = ctx.read_text("Makefile")
    if readme is None:
        res.add("oss-readme-missing", "error", "README.md", "Quick Start OSS: README.md obligatoire manquant")
    if makefile is None:
        res.add("oss-makefile-missing", "error", "Makefile", "Quick Start OSS: Makefile obligatoire manquant")

    env_examples = [
        f for f in ctx.tracked_files
        if re.match(r"^\.env\.(?:example|exemple)", Path(f).name) or f.startswith("examples/env/")
    ]
    if not env_examples:
        res.add("oss-env-example-missing", "error", ".env.example", "Quick Start OSS: aucun `.env.example*` ni `examples/env/*` trouvé")

    secrets_found = 0
    for ef in env_examples:
        etxt = ctx.read_text(ef) or ""
        for lineno, line in enumerate(etxt.splitlines(), start=1):
            if line.lstrip().startswith("#"):
                continue
            for sname, spat in SECRET_EXAMPLE_PATTERNS:
                if spat.search(line):
                    secrets_found += 1
                    res.add("oss-env-example-secret", "error", ef, f"Secret réel potentiel ({sname}) détecté dans un fichier exemple", lineno)

    phantom_targets: list[str] = []
    has_help = False
    if makefile is not None:
        mk_targets = _parse_makefile_targets(makefile)
        has_help = "help" in mk_targets
        if not has_help:
            res.add("oss-makefile-no-help", "error", "Makefile", "Quick Start OSS: cible `help:` manquante dans Makefile")
        if readme is not None:
            doc_targets = _extract_readme_make_targets(readme)
            phantom_targets = sorted(t for t in doc_targets if t not in mk_targets)
            if phantom_targets:
                res.add(
                    "oss-phantom-make-target",
                    "error",
                    "README.md",
                    f"Cible(s) `make` documentée(s) dans README.md mais absente(s) de Makefile: {', '.join(phantom_targets[:8])}",
                )

    compose_files = [
        f for f in ctx.tracked_files
        if "compose" in Path(f).name.lower() and f.endswith((".yml", ".yaml")) and not is_skipped_path(f)
    ]
    compose_set = set(compose_files)
    compose_checked = 0
    if not compose_files:
        res.add("oss-compose-missing", "error", "compose.yaml", "Quick Start OSS: aucun fichier docker compose trouvé")
    elif ctx.run_external_tools and shutil.which("docker"):
        for cf in compose_files:
            p_cf = Path(cf)
            # Skip compose overlay files that patch a sibling base compose.yaml / compose.yml
            is_base_name = p_cf.name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "compose.local.yaml", "compose.local.yml")
            has_sibling_base = (
                (p_cf.parent / "compose.yaml").as_posix() in compose_set
                or (p_cf.parent / "compose.yml").as_posix() in compose_set
            )
            if not is_base_name and has_sibling_base:
                continue
            txt = ctx.read_text(cf) or ""
            if "services:" not in txt or ":?" in txt:
                continue
            proc = subprocess.run(
                ["docker", "compose", "-f", str(ctx.root / cf), "config", "--quiet"],
                capture_output=True,
                text=True,
                check=False,
            )
            compose_checked += 1
            if proc.returncode != 0:
                err_line = (proc.stderr.strip().splitlines() or ["docker compose config failed"])[0]
                res.add("oss-compose-invalid", "error", cf, f"`docker compose config` en échec: {err_line[:180]}")

    errors_after = sum(1 for f in res.findings if f.severity == "error")
    oss_status = "PASS" if errors_after == errors_before else "FAIL"
    return {
        "oss_quickstart_status": oss_status,
        "oss_env_examples": len(env_examples),
        "oss_env_secrets": secrets_found,
        "oss_makefile_help": has_help,
        "oss_phantom_targets": phantom_targets,
        "oss_compose_files": len(compose_files),
        "oss_compose_validated": compose_checked,
    }


def run_g5_legacy_and_oss(ctx: RepoContext, is_oss_quickstart: bool) -> GateResult:
    res = GateResult("G5", "Zéro Legacy / Historique & Protection Quick Start OSS")
    files = sorted(ctx.added_files) if ctx.mode == "pr-diff" else ctx.tracked_files

    legacy_hits = 0
    unreferenced_images = 0

    # Check unreferenced stray images using early-exit lookup (fast even on large repos)
    stray_images = [
        f for f in files
        if not is_skipped_path(f)
        and not FORBIDDEN_HEAVY_RE.search(f)
        and IMAGE_EXT_RE.search(f)
        and not ALLOWED_IMAGE_DIR_RE.search(f)
    ]
    unreferenced_set: set[str] = set()
    if stray_images:
        remaining = {Path(img).name: img for img in stray_images}
        for rf in ctx.tracked_files:
            if not remaining:
                break
            if is_skipped_path(rf) or not rf.endswith((".md", ".html", ".tsx", ".ts", ".jsx", ".js", ".css", ".yml", ".yaml")):
                continue
            t = ctx.read_text(rf, max_bytes=262_144)
            if not t:
                continue
            for bname in list(remaining.keys()):
                if bname in t:
                    remaining.pop(bname, None)
        unreferenced_set = set(remaining.values())

    for rel in files:
        if is_skipped_path(rel):
            continue
        if FORBIDDEN_HEAVY_RE.search(rel):
            legacy_hits += 1
            sev = "error" if (ctx.mode == "pr-diff" or ctx.strict_ratchet) else "warning"
            res.add("legacy-heavy-or-history-artifact", sev, rel, "Artefact historique/lourd interdit dans Git (*.docx, *.mp4, pass[0-9]/, docs/evidence/)")
        elif rel in unreferenced_set:
            unreferenced_images += 1
            sev = "error" if (ctx.mode == "pr-diff" or ctx.strict_ratchet) else "warning"
            res.add("legacy-unreferenced-screenshot", sev, rel, "Capture d'écran brute non référencée hors dossier assets/public/icons")

    handoff_lines = 0
    handoff_txt = ctx.read_text("HANDOFF.md")
    if handoff_txt is not None:
        handoff_lines = len(handoff_txt.splitlines())
        if handoff_lines > 500:
            res.add("handoff-size-alert", "warning", "HANDOFF.md", f"HANDOFF.md contient {handoff_lines} lignes (> 500) — penser à compacter les journaux anciens")

    oss_metrics: dict[str, object] = {"oss_quickstart_status": "N/A"}
    if is_oss_quickstart:
        oss_metrics = _check_oss_quickstart(ctx, res)

    res.metrics = {
        "legacy_artifacts": legacy_hits,
        "unreferenced_screenshots": unreferenced_images,
        "handoff_lines": handoff_lines,
        **oss_metrics,
    }
    return res.finalize()
