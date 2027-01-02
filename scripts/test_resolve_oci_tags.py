#!/usr/bin/env python3
"""Unit tests for resolve_oci_tags.py (OVPT CalVer -dev / -qa / PROD + :latest contract)."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import resolve_oci_tags as rot


class ResolveOciTagsTests(unittest.TestCase):
    def test_dev_and_qa_before_first_release_of_day(self) -> None:
        today = dt.date(2026, 12, 30)
        tags = ["v1.0.2", "v26.12.29.0", "v26.12.30.0-rc.0"]

        dev = rot.resolve_oci_tags(
            event_name="push", ref_type="branch", ref_name="dev",
            git_tags=tags, today_utc=today, workflow_role="publish",
        )
        self.assertTrue(dev.should_push)
        self.assertEqual(dev.channel, "dev")
        self.assertEqual(dev.primary_tag, "v26.12.30.0-dev")
        self.assertEqual(dev.tags, ["v26.12.30.0-dev"])
        self.assertFalse(dev.update_latest)

        qa = rot.resolve_oci_tags(
            event_name="push", ref_type="branch", ref_name="main",
            git_tags=tags, today_utc=today, workflow_role="publish",
        )
        self.assertTrue(qa.should_push)
        self.assertEqual(qa.channel, "qa")
        self.assertEqual(qa.primary_tag, "v26.12.30.0-qa")
        self.assertEqual(qa.tags, ["v26.12.30.0-qa"])
        self.assertFalse(qa.update_latest)

    def test_same_day_increment_after_existing_prod_tag(self) -> None:
        today = dt.date(2026, 12, 30)
        tags = ["v26.12.29.0", "v26.12.30.0"]

        dev = rot.resolve_oci_tags(
            event_name="push", ref_type="branch", ref_name="dev",
            git_tags=tags, today_utc=today, workflow_role="publish",
        )
        qa = rot.resolve_oci_tags(
            event_name="push", ref_type="branch", ref_name="main",
            git_tags=tags, today_utc=today, workflow_role="publish",
        )
        self.assertEqual(dev.primary_tag, "v26.12.30.1-dev")
        self.assertEqual(qa.primary_tag, "v26.12.30.1-qa")

    def test_publish_refuses_tag_and_release_events_anti_race(self) -> None:
        today = dt.date(2026, 12, 30)
        for ev, rt, rn in [
            ("push", "tag", "v26.12.30.0"),
            ("release", "tag", "v26.12.30.0"),
            ("pull_request", "branch", "dev"),
            ("push", "branch", "feat/something"),
        ]:
            res = rot.resolve_oci_tags(
                event_name=ev, ref_type=rt, ref_name=rn,
                git_tags=["v26.12.30.0"], today_utc=today, workflow_role="publish",
            )
            self.assertFalse(res.should_push, f"Must not push for {(ev, rt, rn)}")
            self.assertFalse(res.update_latest)

    def test_publish_rejects_latest_override(self) -> None:
        with self.assertRaises(ValueError):
            rot.resolve_oci_tags(
                event_name="workflow_dispatch", ref_type="branch", ref_name="main",
                git_tags=[], today_utc=dt.date(2026, 12, 30), workflow_role="publish",
                explicit_tag="latest",
            )

    def test_prod_release_promotes_calver_and_latest_with_midnight_rollover_candidates(self) -> None:
        # Commit was pushed to main on 2026-12-30 (after v26.12.30.0) -> tagged v26.12.30.1-qa
        # Train v26.12.31.0 is cut on 2026-12-31 morning on that exact commit!
        res = rot.resolve_oci_tags(
            event_name="push",
            ref_type="tag",
            ref_name="v26.12.31.0",
            git_tags=["v26.12.29.0", "v26.12.30.0", "v26.12.31.0"],
            today_utc=dt.date(2026, 12, 31),
            commit_sha="91346ed2acd4cbf0d1dd6e9ef2b7c17da1bd5175",
            commit_date_utc=dt.date(2026, 12, 30),
            workflow_role="release",
        )
        self.assertTrue(res.should_push)
        self.assertEqual(res.channel, "prod")
        self.assertEqual(res.primary_tag, "v26.12.31.0")
        self.assertEqual(res.tags, ["v26.12.31.0", "latest"])
        self.assertTrue(res.update_latest)
        # Candidate order: same-day QA -> commit-date rollover QA -> previous stable PROD -> legacy
        self.assertEqual(
            res.source_candidates[:3],
            ["v26.12.31.0-qa", "v26.12.30.1-qa", "v26.12.30.0"],
        )
        self.assertIn("main-91346ed2", res.source_candidates)

    def test_prerelease_and_dry_run_never_update_latest(self) -> None:
        rc = rot.resolve_oci_tags(
            event_name="push", ref_type="tag", ref_name="v26.12.31.0-rc.0",
            git_tags=["v26.12.30.0"], today_utc=dt.date(2026, 12, 31),
            commit_sha="a" * 40, workflow_role="release",
        )
        self.assertTrue(rc.should_push)
        self.assertEqual(rc.channel, "prerelease")
        self.assertEqual(rc.tags, ["v26.12.31.0-rc.0"])
        self.assertFalse(rc.update_latest)

        dry = rot.resolve_oci_tags(
            event_name="workflow_dispatch", ref_type="branch", ref_name="main",
            git_tags=["v26.12.30.0"], today_utc=dt.date(2026, 12, 31),
            commit_sha="a" * 40, workflow_role="release",
            explicit_tag="v26.12.31.0", dry_run=True,
        )
        self.assertFalse(dry.should_push)
        self.assertFalse(dry.update_latest)

    def test_cli_github_output_and_json(self) -> None:
        script = str(Path(__file__).resolve().parent / "resolve_oci_tags.py")
        out = subprocess.check_output(
            [
                sys.executable, "-B", script,
                "--role", "release",
                "--event-name", "push",
                "--ref-type", "tag",
                "--ref-name", "v26.12.30.0",
                "--today-utc", "2026-12-30",
                "--git-tags", "v26.12.29.0,v26.12.30.0",
                "--commit-sha", "91346ed2acd4cbf0d1dd6e9ef2b7c17da1bd5175",
                "--format", "github-output",
            ],
            text=True,
        )
        self.assertIn("primary_tag=v26.12.30.0\n", out)
        self.assertIn("tags_csv=v26.12.30.0,latest\n", out)
        self.assertIn("update_latest=true\n", out)

        jout = subprocess.check_output(
            [
                sys.executable, "-B", script,
                "--role", "publish",
                "--event-name", "push",
                "--ref-type", "branch",
                "--ref-name", "main",
                "--today-utc", "2026-12-30",
                "--git-tags", "v26.12.30.0",
                "--format", "json",
            ],
            text=True,
        )
        parsed = json.loads(jout)
        self.assertEqual(parsed["primary_tag"], "v26.12.30.1-qa")
        self.assertFalse(parsed["update_latest"])

    def test_m338f_channel_hardening_invariants(self) -> None:
        today = dt.date(2028, 2, 29)
        tags = ["v28.02.29.0", "v28.02.29.1", "v28.02.29.4-rc.2"]
        # 1. Pre-release suffix NEVER gets :latest even when prerelease_mode="false"
        for suffix in ("rc.0", "rc.3", "beta.1", "dev", "qa"):
            for preview in (True, False):
                res = rot.resolve_oci_tags(
                    event_name="push", ref_type="tag", ref_name=f"v28.02.29.2-{suffix}",
                    git_tags=tags, today_utc=today, workflow_role="release",
                    prerelease_mode="false", dry_run=preview, include_legacy_fallback=False,
                )
                self.assertFalse(res.update_latest)
                self.assertNotIn("latest", res.tags)
        # 2. Feature/fix branch NEVER publishes even when explicit_channel is set
        for chan in ("", "dev", "qa"):
            for branch in ("feature/wizard", "fix/retry"):
                res = rot.resolve_oci_tags(
                    event_name="push", ref_type="branch", ref_name=branch,
                    git_tags=tags, today_utc=today, workflow_role="publish",
                    explicit_channel=chan, include_legacy_fallback=False,
                )
                self.assertFalse(res.should_push)
                self.assertEqual(res.tags, [])
        # 3. explicit_tag with surrounding whitespace is normalized cleanly
        for branch, chan in (("main", "qa"), ("dev", "dev")):
            for ws in (" ", "  ", "\t", ""):
                val = f"v28.02.29.2-{chan}"
                res = rot.resolve_oci_tags(
                    event_name="push", ref_type="branch", ref_name=branch,
                    git_tags=tags, today_utc=today, workflow_role="publish",
                    explicit_tag=f"{ws}{val}{ws}", include_legacy_fallback=False,
                )
                self.assertEqual(res.primary_tag, val)
                self.assertEqual(res.tags, [val])


if __name__ == "__main__":
    unittest.main()
