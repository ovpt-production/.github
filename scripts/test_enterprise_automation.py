#!/usr/bin/env python3
"""Unit tests for OVPT Enterprise automation scripts (ghcr_retention, ci_burst_router, sync_control_tower)."""

from __future__ import annotations

import datetime as dt
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_burst_router as burst
import ghcr_retention as ghcr
import sync_control_tower as ct


class EnterpriseAutomationTests(unittest.TestCase):
    def test_ghcr_retention_preserves_calver_latest_recent_and_purges_old_stale(self) -> None:
        now = dt.datetime(2026, 12, 23, 12, 0, tzinfo=dt.timezone.utc)
        old = (now - dt.timedelta(days=45)).isoformat().replace("+00:00", "Z")
        fresh = (now - dt.timedelta(days=5)).isoformat().replace("+00:00", "Z")
        versions = [
            {"id": 1, "updated_at": old, "metadata": {"container": {"tags": ["v26.12.19.0"]}}},  # CalVer -> KEEP
            {"id": 2, "updated_at": old, "metadata": {"container": {"tags": ["latest"]}}},  # latest -> KEEP
            {"id": 3, "updated_at": fresh, "metadata": {"container": {"tags": ["sha-aaa"]}}},  # fresh -> KEEP (1/2)
            {"id": 4, "updated_at": old, "metadata": {"container": {"tags": ["sha-bbb"]}}},  # keep_recent -> KEEP (2/2)
            {"id": 5, "updated_at": old, "metadata": {"container": {"tags": ["sha-ccc"]}}},  # old overflow -> DELETE
            {"id": 6, "updated_at": old, "metadata": {"container": {"tags": []}}},  # old untagged -> DELETE
            {"id": 7, "updated_at": fresh, "metadata": {"container": {"tags": []}}},  # fresh untagged -> KEEP
        ]
        keep, delete = ghcr.select_versions_to_delete(versions, keep_recent=2, min_age_days=30, now_utc=now)
        self.assertEqual({v["id"] for v in keep}, {1, 2, 3, 4, 7})
        self.assertEqual({v["id"] for v in delete}, {5, 6})

    def test_burst_router_state_machine_hysteresis_and_kill_switch(self) -> None:
        # Kill switch disabled always restores/keeps NAS
        self.assertEqual(
            burst.decide_target_ci_runs_on(
                burst_enabled=False, current_value=burst.BURST_VALUE, nas_online=7, nas_busy=7, queued_total=5, queued_aged=5
            )[0],
            burst.NAS_VALUE,
        )
        # Saturated NAS + 3 aged queued runs -> BURST
        self.assertEqual(
            burst.decide_target_ci_runs_on(
                burst_enabled=True, current_value=burst.NAS_VALUE, nas_online=7, nas_busy=7, queued_total=4, queued_aged=3
            )[0],
            burst.BURST_VALUE,
        )
        # Saturated NAS but only 2 aged queued runs (< threshold 3) -> stay NAS
        self.assertEqual(
            burst.decide_target_ci_runs_on(
                burst_enabled=True, current_value=burst.NAS_VALUE, nas_online=7, nas_busy=7, queued_total=2, queued_aged=2
            )[0],
            burst.NAS_VALUE,
        )
        # In BURST and queue drained -> return to NAS
        self.assertEqual(
            burst.decide_target_ci_runs_on(
                burst_enabled=True, current_value=burst.BURST_VALUE, nas_online=7, nas_busy=5, queued_total=0, queued_aged=0
            )[0],
            burst.NAS_VALUE,
        )
        # In BURST and NAS still >= 60% busy with queued work -> stay BURST
        self.assertEqual(
            burst.decide_target_ci_runs_on(
                burst_enabled=True, current_value=burst.BURST_VALUE, nas_online=7, nas_busy=5, queued_total=2, queued_aged=1
            )[0],
            burst.BURST_VALUE,
        )

    def test_control_tower_track_classification(self) -> None:
        self.assertEqual(ct.classify_track("ovpt-dam", "[CVE-Watch] Vulnérabilités", []), "Security / CVE-Watch")
        self.assertEqual(ct.classify_track("unleash", "release(m293): promote dev to main", []), "Release / Promote")
        self.assertEqual(ct.classify_track(".github", "chore: sync rules", []), "Governance")
        self.assertEqual(ct.classify_track("ovpt-aifm", "feat: add dark mode", []), "Feature / Fix")


if __name__ == "__main__":
    unittest.main()
