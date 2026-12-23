#!/usr/bin/env python3
"""Weekly GHCR container package retention guard for ovpt-production (stdlib only).

Preserves 100% of CalVer release tags (vYY.MM.DD.FIX), `latest`, and the N freshest
non-CalVer tagged versions per package; purges older stale/untagged versions older
than `min_age_days` so GHCR never accumulates unbounded history.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import urllib.parse
from typing import Any

ORG = "ovpt-production"
CALVER_TAG_RE = re.compile(r"^v[0-9]{2}\.(?:0[1-9]|1[0-2])\.(?:0[1-9]|[12][0-9]|3[01])\.[0-9]+$")


def gh_api(endpoint: str, method: str = "GET") -> tuple[int, Any, str]:
    cmd = ["gh", "api", endpoint]
    if method != "GET":
        cmd.extend(["-X", method])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    data: Any = None
    if proc.stdout.strip():
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            data = proc.stdout.strip()
    return proc.returncode, data, proc.stderr.strip()


def select_versions_to_delete(
    versions: list[dict[str, Any]],
    *,
    keep_recent: int = 5,
    min_age_days: int = 30,
    now_utc: dt.datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (to_keep, to_delete) from a GHCR container package version list."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=min_age_days)

    def _updated(v: dict[str, Any]) -> dt.datetime:
        raw = str(v.get("updated_at") or v.get("created_at") or "")
        try:
            return dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return now

    sorted_vers = sorted(versions, key=_updated, reverse=True)
    to_keep: list[dict[str, Any]] = []
    to_delete: list[dict[str, Any]] = []
    non_calver_kept = 0

    for v in sorted_vers:
        tags = ((v.get("metadata") or {}).get("container") or {}).get("tags") or []
        is_protected_tag = any(t == "latest" or CALVER_TAG_RE.match(str(t)) for t in tags)
        age_ok = _updated(v) >= cutoff

        if is_protected_tag or age_ok:
            to_keep.append(v)
            if tags and not is_protected_tag:
                non_calver_kept += 1
            continue

        if tags and non_calver_kept < keep_recent:
            to_keep.append(v)
            non_calver_kept += 1
            continue

        to_delete.append(v)

    return to_keep, to_delete


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OVPT GHCR Retention Cleaner")
    parser.add_argument("--org", default=ORG)
    parser.add_argument("--keep-recent", type=int, default=5)
    parser.add_argument("--min-age-days", type=int, default=30)
    parser.add_argument("--apply", action="store_true", help="Actually delete expired versions (default dry-run)")
    args = parser.parse_args(argv)

    rc, pkgs, err = gh_api(f"orgs/{args.org}/packages?package_type=container&per_page=100")
    if rc != 0 or not isinstance(pkgs, list):
        print(f"ERROR: unable to list GHCR packages: {err}")
        return 1

    total_kept = 0
    total_del = 0
    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"=== OVPT GHCR Retention ({args.org}, mode={mode}, keep_recent={args.keep_recent}, min_age_days={args.min_age_days}) ===")

    for pkg in pkgs:
        name = str(pkg.get("name") or "")
        enc = urllib.parse.quote(name, safe="")
        rc_v, vers, err_v = gh_api(f"orgs/{args.org}/packages/container/{enc}/versions?per_page=100")
        if rc_v != 0 or not isinstance(vers, list):
            print(f"  [WARN] {name}: unable to list versions ({err_v})")
            continue
        keep, delete = select_versions_to_delete(
            vers, keep_recent=args.keep_recent, min_age_days=args.min_age_days
        )
        total_kept += len(keep)
        deleted_ok = 0
        for v in delete:
            vid = v["id"]
            if args.apply:
                rc_d, _, err_d = gh_api(f"orgs/{args.org}/packages/container/{enc}/versions/{vid}", method="DELETE")
                if rc_d == 0:
                    deleted_ok += 1
                else:
                    print(f"    [WARN] failed delete {name} version {vid}: {err_d}")
            else:
                deleted_ok += 1
        total_del += deleted_ok
        print(f"  {name:28s}: total={len(vers):3d} keep={len(keep):3d} {'deleted' if args.apply else 'would_delete'}={deleted_ok:3d}")

    print(f"=== SUMMARY ({mode}): packages={len(pkgs)} kept={total_kept} {'deleted' if args.apply else 'would_delete'}={total_del} ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
