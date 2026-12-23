#!/usr/bin/env python3
"""OVPT Dynamic CI Burst Router (NAS <-> GitHub-hosted 50,000 included min/mo, stdlib only).

Safely automates temporary overflow from k8s-ci-01 self-hosted `nas` runners to `ubuntu-24.04`
(included in GitHub Enterprise Cloud's 50,000 Linux min/mo quota) ONLY when:
  1. Org variable `CI_BURST_ENABLED` == "true" (safe opt-in kill switch).
  2. Live `nas` runners (excluding `nas-release`) are 100% saturated (or offline) AND
     >= `queue_threshold` non-release workflow runs have been queued >= `min_queue_age_s`.
  3. Automatically restores `CI_RUNS_ON = '["self-hosted","nas"]'` as soon as NAS runners
     are online AND (queue drained OR busy ratio < 60%) — or immediately when disabled.
  4. NEVER modifies `CI_RELEASE_RUNS_ON` (release/signing pool stays strictly isolated).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
from typing import Any

ORG = "ovpt-production"
REPOS = ("ovpt-aifm", "ovpt-hector", "ovpt-dam", "ovpt-scribe", "ovtp-ops-console", "ai-guard", "unleash")
NAS_VALUE = '["self-hosted","nas"]'
BURST_VALUE = '["ubuntu-24.04"]'
RELEASE_WORKFLOW_KEYWORDS = ("release", "cve-watch", "cve-auto-tag", "cve-merge")


def gh_api(endpoint: str, method: str = "GET", payload: dict[str, Any] | None = None) -> tuple[int, Any, str]:
    cmd = ["gh", "api", endpoint]
    if method != "GET":
        cmd.extend(["-X", method])
    stdin = json.dumps(payload) if payload is not None else None
    if stdin is not None:
        cmd.extend(["--input", "-"])
    proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=False)
    data: Any = None
    if proc.stdout.strip():
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            data = proc.stdout.strip()
    return proc.returncode, data, proc.stderr.strip()


def decide_target_ci_runs_on(
    *,
    burst_enabled: bool,
    current_value: str,
    nas_online: int,
    nas_busy: int,
    queued_total: int,
    queued_aged: int,
    queue_threshold: int = 3,
) -> tuple[str, str]:
    """Pure state-machine decision with hysteresis. Returns (desired_value, reason)."""
    if not burst_enabled:
        if current_value != NAS_VALUE:
            return NAS_VALUE, "burst_disabled_restore_nas"
        return NAS_VALUE, "burst_disabled_keep_nas"

    if nas_online == 0:
        if queued_total > 0:
            return BURST_VALUE, "nas_offline_with_queued_work"
        return current_value or NAS_VALUE, "nas_offline_idle_no_change"

    busy_ratio = nas_busy / nas_online
    if current_value == NAS_VALUE:
        if nas_busy >= nas_online and queued_aged >= queue_threshold:
            return BURST_VALUE, f"nas_saturated_{nas_busy}/{nas_online}_queued_aged={queued_aged}"
        return NAS_VALUE, f"nas_healthy_{nas_busy}/{nas_online}_queued_aged={queued_aged}"

    # Currently in BURST mode -> return to NAS once queue drains or NAS load drops below 60%
    if queued_total == 0 or busy_ratio < 0.6:
        return NAS_VALUE, f"nas_recovered_{nas_busy}/{nas_online}_queued={queued_total}"
    return BURST_VALUE, f"stay_in_burst_{nas_busy}/{nas_online}_queued={queued_total}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OVPT Dynamic CI Burst Router")
    parser.add_argument("--org", default=ORG)
    parser.add_argument("--queue-threshold", type=int, default=3)
    parser.add_argument("--min-queue-age-s", type=int, default=180)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    # 1. Read org variables
    rc_v, v_resp, err_v = gh_api(f"orgs/{args.org}/actions/variables?per_page=100")
    if rc_v != 0 or not isinstance(v_resp, dict):
        print(f"ERROR: cannot read org variables: {err_v}")
        return 1
    vmap = {v["name"]: v["value"] for v in v_resp.get("variables") or []}
    burst_enabled = str(vmap.get("CI_BURST_ENABLED", "false")).strip().lower() == "true"
    current_val = str(vmap.get("CI_RUNS_ON", NAS_VALUE)).strip()

    # 2. Read live org self-hosted runners (only `nas` pool, never `nas-release`)
    rc_r, r_resp, err_r = gh_api(f"orgs/{args.org}/actions/runners?per_page=100")
    if rc_r != 0 or not isinstance(r_resp, dict):
        print(f"ERROR: cannot read org runners: {err_r}")
        return 1
    nas_online = 0
    nas_busy = 0
    for rn in r_resp.get("runners") or []:
        labels = {str(lb.get("name", "")).lower() for lb in (rn.get("labels") or [])}
        if "nas" not in labels or "nas-release" in labels:
            continue
        if rn.get("status") == "online":
            nas_online += 1
            if rn.get("busy"):
                nas_busy += 1

    # 3. Count queued non-release workflow runs across all 7 product repos
    now = dt.datetime.now(dt.timezone.utc)
    queued_total = 0
    queued_aged = 0
    for repo in REPOS:
        rc_q, q_resp, _ = gh_api(f"repos/{args.org}/{repo}/actions/runs?status=queued&per_page=20")
        if rc_q != 0 or not isinstance(q_resp, dict):
            continue
        for run in q_resp.get("workflow_runs") or []:
            wname = str(run.get("name") or "").lower()
            if any(k in wname for k in RELEASE_WORKFLOW_KEYWORDS):
                continue
            queued_total += 1
            created = str(run.get("created_at") or "")
            try:
                age_s = (now - dt.datetime.fromisoformat(created.replace("Z", "+00:00"))).total_seconds()
                if age_s >= args.min_queue_age_s:
                    queued_aged += 1
            except ValueError:
                pass

    desired, reason = decide_target_ci_runs_on(
        burst_enabled=burst_enabled,
        current_value=current_val,
        nas_online=nas_online,
        nas_busy=nas_busy,
        queued_total=queued_total,
        queued_aged=queued_aged,
        queue_threshold=args.queue_threshold,
    )
    print(
        f"burst_enabled={burst_enabled} current={current_val} desired={desired} "
        f"nas={nas_busy}/{nas_online} queued={queued_total} aged={queued_aged} reason={reason}"
    )

    if desired != current_val:
        if args.dry_run:
            print(f"[DRY-RUN] Would PATCH org var CI_RUNS_ON -> {desired}")
        else:
            rc_p, _, err_p = gh_api(
                f"orgs/{args.org}/actions/variables/CI_RUNS_ON",
                method="PATCH",
                payload={"name": "CI_RUNS_ON", "value": desired, "visibility": "all"},
            )
            if rc_p != 0:
                print(f"ERROR: failed to update CI_RUNS_ON: {err_p}")
                return 1
            print(f"[APPLIED] Updated org var CI_RUNS_ON -> {desired} ({reason})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
