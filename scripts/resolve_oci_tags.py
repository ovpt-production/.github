#!/usr/bin/env python3
"""OVPT Canonical OCI Channel & Release Tag Resolver (CalVer vYY.MM.DD.FIX).

Strict Python 3 stdlib only. Shared across all 7 OVPT repositories
(canonical source in ovtp-ops/scripts/release/resolve_oci_tags.py and mirrored
in ovpt-production/.github/scripts/resolve_oci_tags.py).

Channel contract (docs/release-contract.md §0bis):
  - DEV (`dev` branch)                     -> `vYY.MM.DD.FIX-dev` (never `latest`)
  - QA (`main` branch)                     -> `vYY.MM.DD.FIX-qa`  (never `latest`)
  - Pre-release (`vYY.MM.DD.FIX-rc.N`)     -> `vYY.MM.DD.FIX-rc.N` (never `latest`)
  - PROD (`release.yml` on `vYY.MM.DD.FIX`) -> `vYY.MM.DD.FIX` + `latest`
  - PR / feature branches                  -> `should_push=false` (never pushes)

Where `vYY.MM.DD.FIX` for DEV/QA is the next unused stable UTC train tag for
`today_utc` (e.g. `v26.12.30.0` before the first release of the day, then
`v26.12.30.1` immediately after `v26.12.30.0` exists).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

CALVER_RE = re.compile(
    r"^v(?P<yy>[0-9]{2})\.(?P<mm>0[1-9]|1[0-2])\.(?P<dd>0[1-9]|[12][0-9]|3[01])\.(?P<fix>[0-9]+)(?:-(?P<suffix>[0-9A-Za-z.-]+))?$"
)


def parse_calver(tag: str) -> tuple[int, int, int, int, str] | None:
    raw = (tag or "").strip()
    m = CALVER_RE.fullmatch(raw)
    if not m or ".." in raw or raw.endswith((".", ".lock")):
        return None
    yy, mm, dd, fix = int(m.group("yy")), int(m.group("mm")), int(m.group("dd")), int(m.group("fix"))
    try:
        dt.date(2000 + yy, mm, dd)
    except ValueError:
        return None
    return yy, mm, dd, fix, m.group("suffix") or ""


def next_calver_for_date(tags: Iterable[str], target_date: dt.date) -> str:
    """Return `vYY.MM.DD.FIX` for the next unused stable release train on `target_date`."""
    yy, mm, dd = target_date.year % 100, target_date.month, target_date.day
    max_fix = -1
    for t in tags:
        parsed = parse_calver(t)
        if parsed and parsed[:3] == (yy, mm, dd) and parsed[4] == "":
            if parsed[3] > max_fix:
                max_fix = parsed[3]
    return f"v{yy:02d}.{mm:02d}.{dd:02d}.{max_fix + 1}"


def previous_stable_calver(tags: Iterable[str], before_tag: str | None = None) -> str:
    """Return the newest stable `vYY.MM.DD.FIX` tag (strictly older than `before_tag` if given)."""
    limit = parse_calver(before_tag) if before_tag else None
    best_key: tuple[int, int, int, int] | None = None
    best_tag = ""
    for t in tags:
        parsed = parse_calver(t)
        if not parsed or parsed[4] != "":
            continue
        key = parsed[:4]
        if limit and key >= limit[:4]:
            continue
        if best_key is None or key > best_key:
            best_key = key
            best_tag = t
    return best_tag


def list_git_tags(repo_dir: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "tag", "-l", "v*"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def git_commit_utc_date(repo_dir: Path, commit_sha: str) -> dt.date | None:
    if not commit_sha:
        return None
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "show", "-s", "--format=%ct", commit_sha],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip().isdigit():
        return None
    return dt.datetime.fromtimestamp(int(proc.stdout.strip()), tz=dt.timezone.utc).date()


def compute_release_source_candidates(
    target_tag: str,
    commit_sha: str,
    tags: Iterable[str],
    *,
    commit_date_utc: dt.date | None = None,
    include_legacy_fallback: bool = True,
) -> list[str]:
    """Ordered candidate OCI source tags for zero-rebuild promotion in release.yml.

    Callers MUST verify `org.opencontainers.image.revision == commit_sha` (or SLSA
    provenance revision) on every candidate before re-tagging.
    """
    tag_list = list(tags)
    parsed = parse_calver(target_tag)
    if not parsed:
        raise ValueError(f"Invalid CalVer target tag: {target_tag!r}")
    base_core = f"v{parsed[0]:02d}.{parsed[1]:02d}.{parsed[2]:02d}.{parsed[3]}"
    prev_stable = previous_stable_calver(tag_list, before_tag=base_core)

    ordered: list[str] = []

    def add(cand: str) -> None:
        if cand and cand not in ordered:
            ordered.append(cand)

    # 1. Exact train QA candidate (primary canonical path)
    add(f"{base_core}-qa")

    # 2. Midnight-UTC rollover QA candidate (commit pushed on main on previous UTC day)
    if commit_date_utc is not None:
        prior_tags = [
            t for t in tag_list
            if (pt := parse_calver(t)) is not None and pt[4] == "" and pt[:4] < parsed[:4]
        ]
        commit_day_calver = next_calver_for_date(prior_tags, commit_date_utc)
        add(f"{commit_day_calver}-qa")

    # 3. Previous stable PROD tag (aligned maintenance train with zero new commit)
    if prev_stable:
        add(prev_stable)

    # 4. Pre-release / dev candidate for explicit RC dry-runs or dev pre-releases
    if parsed[4]:
        add(f"{base_core}-dev")

    # 5. Transitional legacy fallback (during rollout from main-<sha>/sha-<sha> to CalVer -qa)
    if include_legacy_fallback and commit_sha:
        s7 = commit_sha[:7]
        s8 = commit_sha[:8]
        s12 = commit_sha[:12]
        for leg in (f"main-{s8}", f"main-{s12}", f"sha-{s12}", f"sha-{s8}", f"sha-{s7}", f"sha-{commit_sha}", f"v1-{s8}", f"v1-{s7}"):
            add(leg)

    return ordered


@dataclass(frozen=True)
class TagResolution:
    channel: str
    should_push: bool
    primary_tag: str
    tags: list[str]
    update_latest: bool
    base_calver: str
    source_candidates: list[str]
    reason: str


def resolve_oci_tags(
    *,
    event_name: str,
    ref_type: str,
    ref_name: str,
    git_tags: Iterable[str],
    today_utc: dt.date,
    commit_sha: str = "",
    commit_date_utc: dt.date | None = None,
    workflow_role: str = "publish",
    explicit_tag: str = "",
    explicit_channel: str = "",
    prerelease_mode: str = "auto",
    dry_run: bool = False,
    include_legacy_fallback: bool = True,
) -> TagResolution:
    """Resolve canonical OVPT OCI tags with strict fail-closed invariants."""
    tag_list = list(git_tags)
    role = (workflow_role or "publish").strip().lower()
    if role not in ("publish", "release"):
        raise ValueError(f"Unsupported workflow_role: {workflow_role!r}")

    ev = (event_name or "").strip().lower()
    rtype = (ref_type or "").strip().lower()
    rname = (ref_name or "").strip()

    # Guard: publish workflows NEVER build/push on tag pushes or GitHub releases (anti-race!)
    if role == "publish":
        if rtype == "tag" or ev == "release":
            return TagResolution(
                channel="forbidden-on-publish",
                should_push=False,
                primary_tag="",
                tags=[],
                update_latest=False,
                base_calver="",
                source_candidates=[],
                reason="publish workflow must never push on tag/release events (reserved for release.yml)",
            )
        if ev == "pull_request":
            return TagResolution(
                channel="pr",
                should_push=False,
                primary_tag="",
                tags=[],
                update_latest=False,
                base_calver="",
                source_candidates=[],
                reason="pull_request builds never push remote OCI tags",
            )

        chan = (explicit_channel or "").strip().lower()
        if not chan:
            if rname == "main":
                chan = "qa"
            elif rname == "dev":
                chan = "dev"
            else:
                return TagResolution(
                    channel="non-protected-branch",
                    should_push=False,
                    primary_tag="",
                    tags=[],
                    update_latest=False,
                    base_calver="",
                    source_candidates=[],
                    reason=f"branch {rname!r} is neither 'dev' nor 'main' — push disabled",
                )

        if chan not in ("dev", "qa"):
            raise ValueError(f"Invalid publish channel {chan!r}: only 'dev' and 'qa' are permitted in publish workflows")

        if explicit_tag:
            if "latest" in explicit_tag.lower():
                raise ValueError("Tag 'latest' is strictly forbidden in non-PROD publish workflows")
            parsed_exp = parse_calver(explicit_tag)
            if not parsed_exp or parsed_exp[4] != chan:
                raise ValueError(f"Explicit publish tag {explicit_tag!r} must match vYY.MM.DD.FIX-{chan}")
            base = f"v{parsed_exp[0]:02d}.{parsed_exp[1]:02d}.{parsed_exp[2]:02d}.{parsed_exp[3]}"
            primary = explicit_tag
        else:
            base = next_calver_for_date(tag_list, today_utc)
            primary = f"{base}-{chan}"

        return TagResolution(
            channel=chan,
            should_push=not dry_run,
            primary_tag=primary,
            tags=[primary],
            update_latest=False,
            base_calver=base,
            source_candidates=[],
            reason=f"{chan} channel resolved from branch={rname!r} on UTC {today_utc.isoformat()}",
        )

    # role == "release"
    target = (explicit_tag or (rname if rtype == "tag" else "")).strip()
    if not target:
        raise ValueError("release role requires a CalVer tag (from ref_name or --tag)")
    if "latest" in target.lower():
        raise ValueError("Tag 'latest' cannot be passed as a release tag; it is attached automatically on stable PROD releases")
    parsed = parse_calver(target)
    if not parsed:
        raise ValueError(f"Invalid CalVer release tag {target!r} (expected vYY.MM.DD.FIX or vYY.MM.DD.FIX-rc.N)")

    base = f"v{parsed[0]:02d}.{parsed[1]:02d}.{parsed[2]:02d}.{parsed[3]}"
    suffix = parsed[4]
    pm = (prerelease_mode or "auto").strip().lower()
    is_prerelease = (pm == "true") or (pm == "auto" and bool(suffix))
    if suffix in ("dev", "qa"):
        is_prerelease = True

    candidates = compute_release_source_candidates(
        target,
        commit_sha,
        tag_list,
        commit_date_utc=commit_date_utc,
        include_legacy_fallback=include_legacy_fallback,
    )

    if dry_run:
        return TagResolution(
            channel="prerelease" if is_prerelease else "prod",
            should_push=False,
            primary_tag=target,
            tags=[target] if is_prerelease else [target, "latest"],
            update_latest=False,
            base_calver=base,
            source_candidates=candidates,
            reason="dry_run=true — no remote re-tag or :latest update",
        )

    if is_prerelease:
        return TagResolution(
            channel="prerelease",
            should_push=True,
            primary_tag=target,
            tags=[target],
            update_latest=False,
            base_calver=base,
            source_candidates=candidates,
            reason="pre-release tag — :latest is NOT updated",
        )

    return TagResolution(
        channel="prod",
        should_push=True,
        primary_tag=target,
        tags=[target, "latest"],
        update_latest=True,
        base_calver=base,
        source_candidates=candidates,
        reason="stable PROD release — promotes both CalVer tag and :latest after gate + Cosign v3 verification",
    )


def _parse_date(raw: str) -> dt.date:
    return dt.date.fromisoformat(raw.strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OVPT Canonical OCI CalVer Tag Resolver")
    parser.add_argument("--role", choices=["publish", "release"], default="publish")
    parser.add_argument("--repo-dir", default=".", help="Git repository root for reading v* tags & commit date")
    parser.add_argument("--event-name", default=os.environ.get("GITHUB_EVENT_NAME", "push"))
    parser.add_argument("--ref-type", default=os.environ.get("GITHUB_REF_TYPE", "branch"))
    parser.add_argument("--ref-name", default=os.environ.get("GITHUB_REF_NAME", ""))
    parser.add_argument("--commit-sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--tag", default="", help="Explicit CalVer tag (required for workflow_dispatch release)")
    parser.add_argument("--channel", default="", help="Explicit publish channel override (dev|qa)")
    parser.add_argument("--prerelease", choices=["auto", "true", "false"], default="auto")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-legacy-fallback", action="store_true")
    parser.add_argument("--today-utc", default="", help="Override UTC date YYYY-MM-DD (tests)")
    parser.add_argument("--git-tags", default="", help="Comma-separated git tags override (tests)")
    parser.add_argument("--format", choices=["json", "github-output"], default="json")
    parser.add_argument("--require-pushable", action="store_true", help="Exit 2 if should_push is false")
    args = parser.parse_args(argv)

    repo_dir = Path(args.repo_dir).resolve()
    tags = [t.strip() for t in args.git_tags.split(",") if t.strip()] if args.git_tags else list_git_tags(repo_dir)
    today = _parse_date(args.today_utc) if args.today_utc else dt.datetime.now(dt.timezone.utc).date()
    commit_date = git_commit_utc_date(repo_dir, args.commit_sha) if args.commit_sha and not args.git_tags else None

    try:
        res = resolve_oci_tags(
            event_name=args.event_name,
            ref_type=args.ref_type,
            ref_name=args.ref_name,
            git_tags=tags,
            today_utc=today,
            commit_sha=args.commit_sha,
            commit_date_utc=commit_date,
            workflow_role=args.role,
            explicit_tag=args.tag,
            explicit_channel=args.channel,
            prerelease_mode=args.prerelease,
            dry_run=args.dry_run,
            include_legacy_fallback=not args.no_legacy_fallback,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "github-output":
        print(f"channel={res.channel}")
        print(f"should_push={'true' if res.should_push else 'false'}")
        print(f"primary_tag={res.primary_tag}")
        print(f"tags_csv={','.join(res.tags)}")
        print(f"update_latest={'true' if res.update_latest else 'false'}")
        print(f"base_calver={res.base_calver}")
        print(f"source_candidates_csv={','.join(res.source_candidates)}")
    else:
        print(json.dumps(asdict(res), indent=2, ensure_ascii=False))

    if args.require_pushable and not res.should_push:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
