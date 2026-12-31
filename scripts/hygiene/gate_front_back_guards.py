"""G8 (OVPT Front Guard CI mirror) and G9 (OVPT Back/E2E Static Guard CI mirror)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Callable

from .models import GIT_SAFE_CONFIG, GateResult, RepoContext

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load_front_guard():
    import ovpt_front_guard as fg

    return fg


def _load_back_guard():
    import ovpt_back_guard as bg

    return bg


def _git_name_status_z(repo_root: Path, base_ref: str, head_ref: str) -> bytes:
    proc = subprocess.run(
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
        check=False,
    )
    if proc.returncode != 0:
        proc = subprocess.run(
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
            check=False,
        )
    return proc.stdout if proc.returncode == 0 else b""


def _git_diff_u0(run_git_fn, repo_root: Path, base_ref: str, head_ref: str, files: list[str]) -> str:
    if not files:
        return ""
    p = run_git_fn(repo_root, "diff", "--no-ext-diff", "--no-color", "-U0", f"{base_ref}...{head_ref}", "--", *files)
    if p.returncode != 0:
        p = run_git_fn(repo_root, "diff", "--no-ext-diff", "--no-color", "-U0", base_ref, head_ref, "--", *files)
    return p.stdout if p.returncode == 0 else ""


def _make_ref_loader(
    ctx: RepoContext,
    batch_reader: Callable[[Path, list[str]], dict[str, str | None]],
    run_git_fn,
    norm_fn: Callable[[str], str],
    preload_files: list[str],
) -> Callable[[str], str | None]:
    ref = ctx.head_ref or "HEAD"
    if ref == "HEAD":
        # Prefer working tree / HEAD blobs cleanly
        batch = batch_reader(ctx.root, [f"HEAD:{p}" for p in preload_files])
        cache: dict[str, str | None] = {p: batch.get(f"HEAD:{p}") for p in preload_files}

        def load_head(rel: str) -> str | None:
            norm = norm_fn(rel)
            if norm in cache and cache[norm] is not None:
                return cache[norm]
            txt = ctx.read_text(norm)
            if txt is not None:
                cache[norm] = txt
                return txt
            p = run_git_fn(ctx.root, "show", f"HEAD:{norm}")
            cache[norm] = p.stdout if p.returncode == 0 else None
            return cache[norm]

        return load_head

    batch = batch_reader(ctx.root, [f"{ref}:{p}" for p in preload_files])
    cache = {p: batch.get(f"{ref}:{p}") for p in preload_files}

    def load_ref(rel: str) -> str | None:
        norm = norm_fn(rel)
        if norm in cache:
            return cache[norm]
        p = run_git_fn(ctx.root, "show", f"{ref}:{norm}")
        cache[norm] = p.stdout if p.returncode == 0 else None
        return cache[norm]

    return load_ref


def run_g8_front_guard(ctx: RepoContext, enabled: bool) -> GateResult:
    """Gate G8 — Server-side CI mirror of `ovpt_front_guard.py` (blocks `--no-verify` bypasses)."""
    res = GateResult("G8", "Garde-Fous Front OVPT (Miroir CI ovpt_front_guard)")
    fg = _load_front_guard()
    if not enabled or fg.is_nubi_repo(ctx.root):
        res.status = "SKIPPED"
        res.metrics = {"front_guard_enabled": False, "front_guard_violations": 0}
        return res

    if ctx.mode == "pr-diff" and ctx.base_ref:
        front_changed = sorted({fg.normalize_rel(f) for f in ctx.changed_files if fg.is_front_file(f)})
        if not front_changed:
            res.metrics = {"front_guard_enabled": True, "front_guard_files": 0, "front_guard_violations": 0}
            return res.finalize()

        diff_txt = _git_diff_u0(fg.run_git, ctx.root, ctx.base_ref, ctx.head_ref or "HEAD", front_changed)
        diffs = fg.parse_unified_diff(diff_txt)
        ref = ctx.head_ref or "HEAD"
        locale_files = sorted(
            set(fg._list_locale_files_at_ref(ctx.root, ref))
            | {f for f in front_changed if fg.is_locale_file(f)}
        )
        loader = _make_ref_loader(
            ctx,
            fg._batch_read_git_blobs,
            fg.run_git,
            fg.normalize_rel,
            sorted(set(front_changed) | set(locale_files)),
        )
        violations = fg.audit_changes(front_changed, diffs, loader, locale_files, strict=False)
        for v in violations:
            res.add(v.rule, "error", v.file, f"{v.message} ({v.fix_hint})", v.line)
        res.metrics = {
            "front_guard_enabled": True,
            "front_guard_files": len(front_changed),
            "front_guard_violations": len(violations),
        }
        return res.finalize()

    # Full mode (push/manual): audit all locale catalogs without breaking legacy non-locale stock
    locale_files = sorted(f for f in ctx.tracked_files if fg.is_locale_file(f))
    if not locale_files:
        res.metrics = {"front_guard_enabled": True, "front_guard_files": 0, "front_guard_violations": 0}
        return res.finalize()

    parse_errors: list = []
    catalogs = fg.load_locale_catalogs(ctx.read_text, locale_files, strict_parse_errors=parse_errors)
    violations = list(parse_errors)
    for cat in catalogs:
        violations.extend(fg.check_locale_catalog_parity_and_quality(cat, {}, ctx.read_text, strict=True))
    sev = "error" if ctx.strict_ratchet else "warning"
    for v in violations:
        res.add(v.rule, sev, v.file, f"{v.message} ({v.fix_hint})", v.line)
    res.metrics = {
        "front_guard_enabled": True,
        "front_guard_files": len(locale_files),
        "front_guard_violations": len(violations),
    }
    return res.finalize()


def run_g9_back_guard(ctx: RepoContext, enabled: bool) -> GateResult:
    """Gate G9 — Server-side CI mirror of `ovpt_back_guard.py` (blocks `--no-verify` bypasses)."""
    res = GateResult("G9", "Garde-Fous Backend & E2E Statique (Miroir CI ovpt_back_guard)")
    bg = _load_back_guard()
    if not enabled or bg.is_nubi_repo(ctx.root):
        res.status = "SKIPPED"
        res.metrics = {"back_guard_enabled": False, "back_guard_violations": 0}
        return res

    if ctx.mode == "pr-diff" and ctx.base_ref:
        raw_ns = _git_name_status_z(ctx.root, ctx.base_ref, ctx.head_ref or "HEAD")
        changed_all, added_or_renamed = bg.parse_name_status_z(raw_ns)
        relevant = sorted({bg.normalize_rel(f) for f in changed_all if bg.is_relevant_file(f)})
        if not relevant:
            res.metrics = {"back_guard_enabled": True, "back_guard_files": 0, "back_guard_violations": 0}
            return res.finalize()

        diff_txt = _git_diff_u0(bg.run_git, ctx.root, ctx.base_ref, ctx.head_ref or "HEAD", relevant)
        diffs = bg.parse_unified_diff(diff_txt)
        added_norm = {bg.normalize_rel(f) for f in (added_or_renamed | ctx.added_files)}
        loader = _make_ref_loader(
            ctx,
            bg._batch_read_git_blobs,
            bg.run_git,
            bg.normalize_rel,
            relevant,
        )
        violations = bg.audit_changes(
            relevant,
            added_norm,
            diffs,
            loader,
            strict=False,
            pre_ga_active=ctx.pre_ga_clean_slate,
        )
        for v in violations:
            res.add(v.rule, "error", v.file, f"{v.message} ({v.fix_hint})", v.line)
        res.metrics = {
            "back_guard_enabled": True,
            "back_guard_files": len(relevant),
            "back_guard_violations": len(violations),
        }
        return res.finalize()

    # Full mode (push/dogfood): scan tracked files statically without penalizing legacy pre-existing SQL migrations
    relevant = sorted(f for f in ctx.tracked_files if bg.is_relevant_file(f))
    violations = bg.audit_changes(
        relevant,
        set(),
        {},
        ctx.read_text,
        strict=True,
        pre_ga_active=False,
    )
    sev = "error" if ctx.strict_ratchet else "warning"
    for v in violations:
        res.add(v.rule, sev, v.file, f"{v.message} ({v.fix_hint})", v.line)
    res.metrics = {
        "back_guard_enabled": True,
        "back_guard_files": len(relevant),
        "back_guard_violations": len(violations),
    }
    return res.finalize()
