#!/usr/bin/env python3
"""Unit tests for canonical cve_watch.py (Python 3 stdlib only, identical across all 7 repos)."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cve_watch as cw  # noqa: E402


class TestSemverAndTags(unittest.TestCase):
    def test_next_tag_calver_aligned_and_legacy_transition(self) -> None:
        d = dt.date(2026, 12, 19)
        self.assertEqual(cw.compute_next_tag(["v1.0.0", "v1.0.2", "v1.0.1"], today_utc=d), "v26.12.19.0")
        self.assertEqual(cw.compute_next_tag(["v26.12.19.0", "v26.12.18.3"], today_utc=d), "v26.12.19.1")
        self.assertEqual(cw.compute_next_tag(["v26.12.19.0", "v26.12.19.2", "v26.12.19.1"], today_utc=d), "v26.12.19.3")
        self.assertEqual(cw.compute_next_tag(["v26.12.18.5"], today_utc=d), "v26.12.19.0")

    def test_next_tag_ignores_non_matching_and_returns_no_base_tag(self) -> None:
        d = dt.date(2026, 12, 19)
        self.assertEqual(cw.compute_next_tag([], today_utc=d), "NO_BASE_TAG")
        self.assertEqual(cw.compute_next_tag(["V0.0.1", "1.0.0", "v1.0.0-rc1", "release-1"], today_utc=d), "NO_BASE_TAG")

    def test_stage_remediation_never_stages_build_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            (repo / ".github").mkdir(parents=True)
            (repo / ".github/cve-base-refresh.txt").write_text("epoch=2026121901\n")
            (repo / "Cargo.lock").write_text("# lock v1\n")
            subprocess.run(["git", "add", ".github/cve-base-refresh.txt", "Cargo.lock"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            # Mutate allowlisted files AND drop build artifacts (target/, node_modules/, dist/)
            (repo / "Cargo.lock").write_text("# lock v2\n")
            (repo / "target/debug").mkdir(parents=True)
            (repo / "target/debug/bin").write_text("elf")
            (repo / "apps/web/node_modules/pkg").mkdir(parents=True)
            (repo / "apps/web/node_modules/pkg/index.js").write_text("js")
            (repo / "apps/web/dist").mkdir(parents=True)
            (repo / "apps/web/dist/app.js").write_text("bundle")

            cfg = {
                "images": [],
                "rust": [{"manifest": "Cargo.toml", "lockfile": "Cargo.lock"}],
                "node": [{"lockfile": "apps/web/pnpm-lock.yaml", "directory": "apps/web", "manager": "pnpm"}],
                "python": [],
                "pinned_binaries": [],
            }
            staged = cw.stage_remediation_files(repo, cfg)
            self.assertEqual(staged, ["Cargo.lock"])
            diff_cached = subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=repo, text=True).splitlines()
            self.assertEqual(diff_cached, ["Cargo.lock"])

    def test_current_calendar_version_precedes_the_legacy_train(self) -> None:
        tags = ["v1.0.2", "v26.12.22.9", "v26.12.23.2", "v26.12.23.10", "v26.12.23.11-rc.1"]
        for inventory in (tags, list(reversed(tags))):
            self.assertEqual(cw.select_best_tag(inventory, ["v"]), "v26.12.23.10")
        self.assertEqual(cw.select_best_tag(["v1.0.2", "v1.0.10"], ["v"]), "v1.0.10")
        self.assertEqual(cw.select_best_tag(["main-ref", *tags], ["main-", "v"]), "main-ref")

    def test_semver_compatibility_rules(self) -> None:
        self.assertTrue(cw.is_semver_compatible("1.2.3", "1.2.4", "rust"))
        self.assertTrue(cw.is_semver_compatible("1.2.3", "1.9.0", "rust"))
        self.assertFalse(cw.is_semver_compatible("1.2.3", "2.0.0", "rust"))
        # 0.x minor bump is breaking
        self.assertTrue(cw.is_semver_compatible("0.14.2", "0.14.5", "rust"))
        self.assertFalse(cw.is_semver_compatible("0.14.2", "0.15.0", "rust"))
        self.assertFalse(cw.is_semver_compatible("0.0.3", "0.0.4", "rust"))
        # OS packages remain compatible within distro release
        self.assertTrue(cw.is_semver_compatible("3.0.11-1~deb12u2", "3.0.13-1~deb12u1", "os"))
        self.assertTrue(cw.is_semver_compatible("1:4.13.1-1", "1:4.17.5-0+deb13u1", "os"))

    def test_choose_fixed_version_prefers_minimal_compatible(self) -> None:
        ver, is_major = cw.choose_fixed_version("1.2.0", ["2.0.0", "1.2.5", "1.3.0"], "npm")
        self.assertEqual((ver, is_major), ("1.2.5", False))
        ver, is_major = cw.choose_fixed_version("1.2.0", ["2.1.0", "3.0.0"], "npm")
        self.assertEqual((ver, is_major), ("2.1.0", True))

    def test_calendar_requires_a_real_base_day(self) -> None:
        today = dt.date(2026, 12, 23)
        for tag in ("v26.02.29.4", "v26.04.31.0", "v00.02.30.0"):
            with self.subTest(tag=tag):
                self.assertEqual(cw.compute_next_tag([tag], today_utc=today), "NO_BASE_TAG")
                self.assertIsNone(cw.select_best_tag([tag], ["v"]))
        self.assertEqual(cw.compute_next_tag(["v24.02.29.7"], today_utc=dt.date(2024, 2, 29)), "v24.02.29.8")
        self.assertEqual(cw.compute_next_tag(["v26.02.29.4", "v1.0.2"], today_utc=today), "v26.12.23.0")

    def test_next_refresh_epoch(self) -> None:
        fixed_now = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc)
        self.assertEqual(cw.next_refresh_epoch("epoch=2026121700\n", now=fixed_now), "2026121701")
        self.assertEqual(cw.next_refresh_epoch("epoch=2026121705\n", now=fixed_now), "2026121706")
        self.assertEqual(cw.next_refresh_epoch("epoch=2026121699\n", now=fixed_now), "2026121701")


class TestParsersAndClassification(unittest.TestCase):
    def test_trivy_image_parser(self) -> None:
        fixture = {
            "Results": [
                {
                    "Target": "debian:trixie-slim",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0001",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.5.9-1",
                            "FixedVersion": "3.5.10-1~deb13u1",
                            "Severity": "CRITICAL",
                            "Title": "OpenSSL vuln",
                            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2026-0001",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0002",
                            "PkgName": "glibc",
                            "InstalledVersion": "2.41-1",
                            "Severity": "HIGH",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-0003",
                            "PkgName": "zlib",
                            "InstalledVersion": "1.3.0",
                            "FixedVersion": "1.3.1",
                            "Severity": "MEDIUM",
                        },
                    ],
                },
                {
                    "Target": "usr/local/bin/app",
                    "Class": "lang-pkgs",
                    "Type": "gobinary",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-0004",
                            "PkgName": "golang.org/x/net",
                            "InstalledVersion": "0.30.0",
                            "FixedVersion": "0.31.0",
                            "Severity": "HIGH",
                        }
                    ],
                },
            ]
        }
        parsed = cw.deduplicate_findings(cw.parse_trivy_json(fixture, "app-img", "trivy-image"))
        by_id = {f.vuln_id: f for f in parsed}
        self.assertEqual(by_id["CVE-2026-0001"].category, "fixable_critical")
        self.assertEqual(by_id["CVE-2026-0002"].category, "unfixable_high")
        self.assertEqual(by_id["CVE-2026-0003"].category, "medium_low")
        self.assertEqual(by_id["CVE-2026-0004"].category, "manual_major")

    def test_docker_scout_sarif_parser(self) -> None:
        fixture = {
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "rules": [
                                {
                                    "id": "CVE-2026-1000",
                                    "shortDescription": {"text": "Scout issue"},
                                    "helpUri": "https://scout.docker.com/v/CVE-2026-1000",
                                    "properties": {
                                        "cvssV3_severity": "CRITICAL",
                                        "purl": "pkg:deb/debian/openssl@3.5.9-1?os_name=debian",
                                        "fixed_version": "3.5.10-1~deb13u1",
                                    },
                                }
                            ]
                        }
                    },
                    "results": [{"ruleId": "CVE-2026-1000", "message": {"text": "Vulnerable"}}],
                }
            ]
        }
        parsed = cw.deduplicate_findings(cw.parse_scout_sarif(fixture, "app-img"))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].package, "openssl")
        self.assertEqual(parsed[0].ecosystem, "os")
        self.assertEqual(parsed[0].category, "fixable_critical")

    def test_cargo_deny_and_audit_and_ignores(self) -> None:
        ndjson = json.dumps({
            "type": "diagnostic",
            "fields": {
                "code": "A001",
                "severity": "error",
                "advisory": {
                    "id": "RUSTSEC-2026-0010",
                    "package": "ring",
                    "title": "Minor fix in ring",
                    "versions": {"patched": [">=0.17.12"]},
                },
                "graphs": [{"Krate": {"name": "ring", "version": "0.17.10"}}],
            },
        })
        audit_json = {
            "vulnerabilities": {
                "list": [
                    {
                        "advisory": {"id": "RUSTSEC-2026-0010", "package": "ring", "title": "Minor fix in ring", "cvss": "7.8"},
                        "package": {"name": "ring", "version": "0.17.10"},
                        "versions": {"patched": [">=0.17.12"]},
                    },
                    {
                        "advisory": {"id": "RUSTSEC-2026-0099", "package": "hyper", "title": "Major fix", "cvss": "9.1"},
                        "package": {"name": "hyper", "version": "0.14.28"},
                        "versions": {"patched": [">=1.0.0"]},
                    },
                ]
            }
        }
        merged = cw.deduplicate_findings(
            cw.parse_cargo_deny_ndjson(ndjson, "Cargo.lock") + cw.parse_cargo_audit_json(audit_json, "Cargo.lock")
        )
        by_id = {f.vuln_id: f for f in merged}
        self.assertEqual(by_id["RUSTSEC-2026-0010"].scanner, "cargo-deny+cargo-audit")
        self.assertEqual(by_id["RUSTSEC-2026-0010"].category, "fixable_high")
        self.assertEqual(by_id["RUSTSEC-2026-0099"].category, "manual_major")

        with tempfile.TemporaryDirectory() as td:
            deny = Path(td) / "deny.toml"
            deny.write_text('[advisories]\nignore = [\n  "RUSTSEC-2026-0099", # reviewed\n]\n')
            self.assertEqual(cw.parse_deny_toml_ignores(deny), {"RUSTSEC-2026-0099"})

    def test_npm_and_pnpm_audit_parsers(self) -> None:
        npm_fixture = {
            "vulnerabilities": {
                "lodash": {
                    "severity": "high",
                    "range": "<4.17.22",
                    "fixAvailable": {"name": "lodash", "version": "4.17.22", "isSemVerMajor": False},
                    "via": [{"name": "lodash", "severity": "high", "title": "Proto pollution", "url": "https://github.com/advisories/GHSA-1111"}],
                },
                "vite": {
                    "severity": "critical",
                    "range": "5.0.0",
                    "fixAvailable": {"name": "vite", "version": "6.0.0", "isSemVerMajor": True},
                    "via": [{"name": "vite", "severity": "critical", "title": "FS bypass", "url": "https://github.com/advisories/GHSA-2222"}],
                },
                "transitive": {
                    "severity": "high",
                    "range": "<5.0.0",
                    "fixAvailable": True,
                    "via": [{"name": "transitive", "severity": "high", "title": "Transitive", "url": "https://github.com/advisories/GHSA-4444"}],
                },
            }
        }
        npm_res = {f.vuln_id: f for f in cw.deduplicate_findings(cw.parse_npm_audit_json(npm_fixture, "package-lock.json"))}
        self.assertEqual(npm_res["GHSA-1111"].category, "fixable_high")
        self.assertEqual(npm_res["GHSA-2222"].category, "manual_major")
        self.assertEqual(npm_res["GHSA-4444"].category, "fixable_high")

        pnpm_fixture = {
            "advisories": {
                "123": {
                    "module_name": "cross-spawn",
                    "github_advisory_id": "GHSA-3333",
                    "cves": ["CVE-2024-21538"],
                    "severity": "high",
                    "title": "ReDoS",
                    "patched_versions": ">=7.0.5",
                    "findings": [{"version": "7.0.3"}],
                }
            }
        }
        pnpm_res = cw.deduplicate_findings(cw.parse_pnpm_audit_json(pnpm_fixture, "apps/web/pnpm-lock.yaml"))
        self.assertEqual(len(pnpm_res), 1)
        self.assertEqual(pnpm_res[0].category, "fixable_high")

    def test_pip_audit_parser_and_hashed_flag(self) -> None:
        fixture = {
            "dependencies": [
                {
                    "name": "cryptography",
                    "version": "44.0.0",
                    "vulns": [{"id": "PYSEC-2026-1", "fix_versions": ["44.0.2"], "aliases": ["CVE-2026-7777"]}],
                }
            ]
        }
        plain = cw.deduplicate_findings(cw.parse_pip_audit_json(fixture, "ia/requirements-qa.txt", hashed=False))
        self.assertEqual(plain[0].category, "fixable_high")
        hashed = cw.deduplicate_findings(cw.parse_pip_audit_json(fixture, "req.txt", hashed=True))
        self.assertEqual(hashed[0].category, "manual_major")

    def test_binary_finding_and_sarif_export(self) -> None:
        f_high = cw.Finding(
            vuln_id="BIN-DRIFT-TRIVY-HIGH",
            scanner="pinned-binaries",
            ecosystem="binary",
            target=".github/scripts/cve_watch.py",
            package="trivy",
            installed_version="0.76.0",
            fixed_version="0.77.0",
            severity="HIGH",
        )
        f_med = cw.Finding(
            vuln_id="BIN-DRIFT-TRIVY",
            scanner="pinned-binaries",
            ecosystem="binary",
            target=".github/scripts/cve_watch.py",
            package="trivy",
            installed_version="0.76.0",
            fixed_version="0.77.0",
            severity="MEDIUM",
        )
        res_high = cw.deduplicate_findings([f_high])
        self.assertEqual(res_high[0].category, "manual_binary")
        sarif_high = cw.build_sarif(res_high)
        self.assertEqual(sarif_high["version"], "2.1.0")
        self.assertEqual(len(sarif_high["runs"][0]["results"]), 1)
        self.assertEqual(sarif_high["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "7.5")

        res_med = cw.deduplicate_findings([f_med])
        self.assertEqual(res_med[0].category, "manual_binary")
        sarif_med_default = cw.build_sarif(res_med)
        self.assertEqual(sarif_med_default["runs"][0]["tool"]["driver"]["rules"], [])
        self.assertEqual(sarif_med_default["runs"][0]["results"], [])

        sarif_med_all = cw.build_sarif(res_med, actionable_only=False)
        self.assertEqual(len(sarif_med_all["runs"][0]["results"]), 1)
        self.assertEqual(sarif_med_all["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "5.0")

    def test_build_sarif_filters_unfixed_and_medium_low_prevents_severity_bleed_and_deduplicates(self) -> None:
        # 1. unfixable_critical + medium_low -> 0 SARIF result, while count_by_category remains exhaustive
        noise = cw.deduplicate_findings([
            cw.Finding(
                vuln_id="CVE-2026-151128",
                scanner="docker-scout",
                ecosystem="os",
                target="app-api",
                package="perl",
                installed_version=">0",
                fixed_version="",
                severity="CRITICAL",
            ),
            cw.Finding(
                vuln_id="CVE-2026-151128",
                scanner="trivy-image",
                ecosystem="os",
                target="app-api",
                package="perl-base",
                installed_version="5.40.1-6+deb13u1",
                fixed_version="",
                severity="MEDIUM",
            ),
        ])
        self.assertEqual(cw.count_by_category(noise)["unfixable_critical"], 1)
        self.assertEqual(cw.count_by_category(noise)["medium_low"], 1)
        sarif_noise = cw.build_sarif(noise)
        self.assertEqual(sarif_noise["version"], "2.1.0")
        self.assertEqual(sarif_noise["runs"][0]["tool"]["driver"]["rules"], [])
        self.assertEqual(sarif_noise["runs"][0]["results"], [])

        # 2. fixable_critical + fixable_high + manual_major -> included with exact security-severity
        actionable = [
            cw.Finding(
                vuln_id="CVE-2026-2001",
                scanner="trivy-image",
                ecosystem="os",
                target="scribe-bff",
                package="openssl",
                installed_version="3.5.0",
                fixed_version="3.5.1",
                severity="CRITICAL",
            ),
            cw.Finding(
                vuln_id="CVE-2026-2002",
                scanner="cargo-audit",
                ecosystem="rust",
                target="Cargo.lock",
                package="ring",
                installed_version="0.17.10",
                fixed_version="0.17.12",
                severity="HIGH",
            ),
            cw.Finding(
                vuln_id="CVE-2026-2003",
                scanner="cargo-audit",
                ecosystem="rust",
                target="Cargo.lock",
                package="libsqlite3-sys",
                installed_version="0.30.1",
                fixed_version="0.39.0",
                severity="HIGH",
            ),
        ]
        sarif_act = cw.build_sarif(actionable)
        rules_by_id = {r["id"]: r for r in sarif_act["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(set(rules_by_id.keys()), {"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"})
        self.assertEqual(rules_by_id["CVE-2026-2001"]["properties"]["security-severity"], "9.0")
        self.assertEqual(rules_by_id["CVE-2026-2002"]["properties"]["security-severity"], "7.5")
        self.assertEqual(rules_by_id["CVE-2026-2003"]["properties"]["security-severity"], "7.5")
        self.assertEqual(len(sarif_act["runs"][0]["results"]), 3)

        # 3. Same CVE seen in both CRITICAL and HIGH -> distinct ruleIds (-critical 9.0, -high 7.5), zero bleed
        mixed_sev = cw.deduplicate_findings([
            cw.Finding(
                vuln_id="CVE-2026-3000",
                scanner="docker-scout",
                ecosystem="os",
                target="img-a",
                package="libssl",
                installed_version="1.0.0",
                fixed_version="1.0.1",
                severity="CRITICAL",
            ),
            cw.Finding(
                vuln_id="CVE-2026-3000",
                scanner="trivy-image",
                ecosystem="os",
                target="img-b",
                package="libcrypto",
                installed_version="1.0.0",
                fixed_version="1.0.1",
                severity="HIGH",
            ),
        ])
        sarif_mixed = cw.build_sarif(mixed_sev)
        mixed_rules = {r["id"]: r for r in sarif_mixed["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(set(mixed_rules.keys()), {"CVE-2026-3000-critical", "CVE-2026-3000-high"})
        self.assertEqual(mixed_rules["CVE-2026-3000-critical"]["properties"]["security-severity"], "9.0")
        self.assertEqual(mixed_rules["CVE-2026-3000-high"]["properties"]["security-severity"], "7.5")
        self.assertEqual({r["ruleId"] for r in sarif_mixed["runs"][0]["results"]}, {"CVE-2026-3000-critical", "CVE-2026-3000-high"})

        # 4. Same (CVE, package, installed, fixed) across 3 images -> 1 single SARIF result aggregating all 3 targets
        multi_img = cw.deduplicate_findings([
            cw.Finding(
                vuln_id="CVE-2026-4000",
                scanner="trivy-image",
                ecosystem="os",
                target="dam-worker",
                package="libsqlite3-sys",
                installed_version="0.30.1",
                fixed_version="0.39.0",
                severity="HIGH",
                manual_only=True,
            ),
            cw.Finding(
                vuln_id="CVE-2026-4000",
                scanner="cargo-audit",
                ecosystem="os",
                target="dam-api",
                package="libsqlite3-sys",
                installed_version="0.30.1",
                fixed_version="0.39.0",
                severity="HIGH",
                manual_only=True,
            ),
            cw.Finding(
                vuln_id="CVE-2026-4000",
                scanner="trivy-image",
                ecosystem="os",
                target="dam-scan",
                package="libsqlite3-sys",
                installed_version="0.30.1",
                fixed_version="0.39.0",
                severity="HIGH",
                manual_only=True,
            ),
        ])
        sarif_dedup = cw.build_sarif(multi_img)
        self.assertEqual(len(sarif_dedup["runs"][0]["results"]), 1)
        res0 = sarif_dedup["runs"][0]["results"][0]
        self.assertEqual(res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".github/cve-watch.json")
        self.assertIn("targets: dam-api, dam-scan, dam-worker", res0["message"]["text"])
        self.assertIn("via cargo-audit+trivy-image", res0["message"]["text"])

        # 5. count_by_category remains 100% exhaustive on combined findings
        combined = noise + actionable + multi_img
        counts = cw.count_by_category(combined)
        self.assertEqual(counts["unfixable_critical"], 1)
        self.assertEqual(counts["medium_low"], 1)
        self.assertEqual(counts["fixable_critical"], 1)
        self.assertEqual(counts["fixable_high"], 1)
        self.assertEqual(counts["manual_major"], 4)


class TestDockerfileAndGitHelpers(unittest.TestCase):
    def test_parse_final_base_image_and_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "Dockerfile"
            old_sha = "sha256:" + "a" * 64
            new_sha = "sha256:" + "b" * 64
            df.write_text(
                f"FROM rust:1.94-trixie@{old_sha} AS builder\n"
                f"FROM debian:trixie-slim@{old_sha} AS runtime\n"
                "ARG CVE_BASE_REFRESH=0\n"
                "RUN apt-get update && apt-get upgrade -y\n"
                "FROM runtime AS final\n"
            )
            self.assertEqual(cw.parse_final_base_image(df, "final"), f"debian:trixie-slim@{old_sha}")
            changes = cw.refresh_dockerfile_base_digests(df, digest_resolver=lambda ref: new_sha)
            self.assertEqual(len(changes), 2)
            self.assertTrue(cw.bump_dockerfile_refresh_arg(df, "2026121701"))
            content = df.read_text()
            self.assertIn(f"debian:trixie-slim@{new_sha}", content)
            self.assertIn("ARG CVE_BASE_REFRESH=2026121701", content)

    def test_python_requirement_bump_skips_hashed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plain = Path(td) / "req.txt"
            plain.write_text("cryptography==44.0.0\nidna==3.10\n")
            self.assertTrue(cw.bump_python_requirement_line(plain, "cryptography", "44.0.2"))
            self.assertIn("cryptography==44.0.2", plain.read_text())

            hashed = Path(td) / "req-hash.txt"
            hashed.write_text("cryptography==44.0.0 --hash=sha256:deadbeef\n")
            self.assertFalse(cw.bump_python_requirement_line(hashed, "cryptography", "44.0.2"))

    def test_diff_idempotence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            (repo / "f.txt").write_text("v1\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "test(cve-watch): init diff fixture"], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "-q", "-b", "sec/cve-watch"], cwd=repo, check=True)
            (repo / "f.txt").write_text("v2\n")
            subprocess.run(["git", "commit", "-q", "-am", "fix(cve-watch): apply synthetic update"], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "-q", "main"], cwd=repo, check=True)
            subprocess.run(["git", "checkout", "-q", "-b", "candidate"], cwd=repo, check=True)
            (repo / "f.txt").write_text("v2\n")
            subprocess.run(["git", "commit", "-q", "-am", "fix(cve-watch): apply identical update"], cwd=repo, check=True)
            self.assertTrue(cw.is_diff_identical_to_branch(repo, "HEAD", "sec/cve-watch"))
            (repo / "f.txt").write_text("v3\n")
            subprocess.run(["git", "commit", "-q", "-am", "fix(cve-watch): apply different update"], cwd=repo, check=True)
            self.assertFalse(cw.is_diff_identical_to_branch(repo, "HEAD", "sec/cve-watch"))

    def test_select_best_tag_skips_attestations(self) -> None:
        tags = ["sha256-abc.att", "sha256-abc.sig", "dev-12345678", "main-87654321", "v1.0.1", "v1.0.2"]
        self.assertEqual(cw.select_best_tag(tags, ["main-", "v"]), "main-87654321")
        self.assertEqual(cw.select_best_tag(tags, ["v", "main-"]), "v1.0.2")

    def test_validate_catches_bad_workflow_and_accepts_good_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "Dockerfile").write_text("FROM scratch\n")
            (root / ".github/cve-base-refresh.txt").write_text("epoch=2026121700\n")
            (root / ".github/cve-watch.json").write_text(json.dumps({
                "target_branch": "main",
                "images": [{"name": "x", "dockerfile": "Dockerfile", "context": "."}],
                "rust": [], "node": [], "python": [], "pinned_binaries": [],
            }))
            good_watch_wf = (
                "name: test\n"
                "on: workflow_dispatch\n"
                "permissions:\n"
                "  contents: read\n"
                "  actions: read\n"
                "concurrency: {group: g, cancel-in-progress: false}\n"
                "jobs:\n"
                "  j:\n"
                f"    runs-on: {cw.EXPECTED_RUNS_ON}\n"
                "    timeout-minutes: 10\n"
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                "    steps:\n"
                "      - uses: actions/checkout@" + "a" * 40 + "\n"
            )
            good_tag_wf = (
                "name: test-tag\n"
                "on: pull_request\n"
                "permissions:\n"
                "  contents: read\n"
                "concurrency: {group: g, cancel-in-progress: false}\n"
                "jobs:\n"
                "  j:\n"
                f"    runs-on: {cw.EXPECTED_RUNS_ON}\n"
                "    timeout-minutes: 10\n"
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                "    steps:\n"
                "      - uses: actions/checkout@" + "a" * 40 + "\n"
            )
            (root / ".github/workflows/cve-watch.yml").write_text(good_watch_wf)
            (root / ".github/workflows/cve-auto-tag.yml").write_text(good_tag_wf)
            self.assertEqual(cw.validate_repo(root), [])

            bad_wf = (
                good_watch_wf
                .replace("  actions: read\n", "")
                .replace(cw.EXPECTED_RUNS_ON, "self-hosted")
                .replace("@" + "a" * 40, "@v4")
                + "      - run: |\n          git add -A\n          gh pr list\n"
            )
            (root / ".github/workflows/cve-watch.yml").write_text(bad_wf)
            (root / ".github/workflows/cve-auto-tag.yml").write_text(good_tag_wf + "      - run: git push origin refs/tags/v1.0.1\n")
            errs = cw.validate_repo(root)
            self.assertTrue(any("invalid runs-on" in e for e in errs))
            self.assertTrue(any("40-hex" in e for e in errs))
            self.assertTrue(any("actions: read" in e for e in errs))
            self.assertTrue(any("git add -A" in e for e in errs))
            self.assertTrue(any("gh CLI" in e for e in errs))
            self.assertTrue(any("solitary tags" in e for e in errs))

    def test_validate_repo_accepts_dev_and_rejects_dev_deletion_gh_and_tags_in_auto_tag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "Dockerfile").write_text("FROM scratch\n")
            (root / ".github/cve-base-refresh.txt").write_text("epoch=2026121700\n")
            (root / ".github/cve-watch.json").write_text(json.dumps({
                "target_branch": "dev",
                "images": [{"name": "x", "dockerfile": "Dockerfile", "context": "."}],
                "rust": [], "node": [], "python": [], "pinned_binaries": [],
            }))
            for allowed_runs_on in (cw.EXPECTED_RUNS_ON, cw.EXPECTED_PRIVILEGED_RUNS_ON, "ubuntu-24.04"):
                good_wf = (
                    "name: test\n"
                    "on: workflow_dispatch\n"
                    "permissions:\n"
                    "  actions: read\n"
                    "  contents: read\n"
                    "concurrency: {group: g, cancel-in-progress: false}\n"
                    "jobs:\n"
                    "  j:\n"
                    f"    runs-on: {allowed_runs_on}\n"
                    "    timeout-minutes: 10\n"
                    "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@" + "a" * 40 + "\n"
                )
                (root / ".github/workflows/cve-watch.yml").write_text(good_wf)
                (root / ".github/workflows/cve-auto-tag.yml").write_text(good_wf)
                self.assertEqual(cw.validate_repo(root), [], f"failed for runs-on={allowed_runs_on}")

            bad_auto_tag = (
                good_wf
                + "      - run: |\n"
                + "          gh pr create --base main --head dev\n"
                + "          git push origin --delete dev\n"
                + "          git push origin :refs/heads/main\n"
                + "          git push origin refs/tags/v26.12.21.0\n"
            )
            (root / ".github/workflows/cve-auto-tag.yml").write_text(bad_auto_tag)
            errs = cw.validate_repo(root)
            self.assertTrue(any("gh CLI" in e for e in errs), errs)
            self.assertTrue(any("delete" in e.lower() and ("dev" in e or "main" in e) for e in errs), errs)
            self.assertTrue(any("solitary tags" in e for e in errs), errs)

            bad_rest_delete = (
                good_wf
                + "      - run: |\n"
                + '          python3 -c \'cw._gh_rest("DELETE", api, "repos/x/y/git/refs/heads/dev", tok)\'\n'
            )
            (root / ".github/workflows/cve-auto-tag.yml").write_text(bad_rest_delete)
            errs2 = cw.validate_repo(root)
            self.assertTrue(any("delete" in e.lower() and ("dev" in e or "main" in e) for e in errs2), errs2)

    def test_sync_promote_pr_creates_pr_with_merge_method_and_preserves_dev(self) -> None:
        calls: list[tuple[str, str, object]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path, payload))
            if method == "GET" and path == "repos/Needdoliprane/ovpt-scribe/compare/main...dev":
                return 200, {"ahead_by": 2, "status": "ahead"}
            if method == "GET" and path.startswith("repos/Needdoliprane/ovpt-scribe/pulls?"):
                return 200, []
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/labels":
                return 201, {}
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/pulls":
                return 201, {"number": 42, "node_id": "PR_node_42"}
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/issues/42/labels":
                return 200, []
            if method == "POST" and path == "graphql":
                return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 42}}}}
            raise AssertionError(f"Unexpected REST call: {method} {path}")

        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "promote.md"
            body_f.write_text("promote body\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-promote"}):
                with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                    rc = cw.main([
                        "sync-promote-pr",
                        "--api-url", "https://api.github.com",
                        "--repo", "Needdoliprane/ovpt-scribe",
                        "--head", "dev",
                        "--base", "main",
                        "--title", "chore(security): promote dev -> main (CVE-Watch #12)",
                        "--body-file", str(body_f),
                        "--label", "automated-cve-promote",
                        "--auto-merge", "true",
                    ])
        self.assertEqual(rc, 0)
        self.assertFalse(any(m == "DELETE" for m, _, _ in calls), "dev must never be deleted")
        create_calls = [p for m, path, p in calls if m == "POST" and path == "repos/Needdoliprane/ovpt-scribe/pulls"]
        self.assertEqual(len(create_calls), 1)
        self.assertEqual(create_calls[0]["head"], "dev")
        self.assertEqual(create_calls[0]["base"], "main")
        label_calls = [p for m, path, p in calls if m == "POST" and path == "repos/Needdoliprane/ovpt-scribe/issues/42/labels"]
        self.assertEqual(label_calls, [{"labels": ["security", "automated-cve-promote"]}])
        gql_calls = [p for m, path, p in calls if m == "POST" and path == "graphql"]
        self.assertEqual(len(gql_calls), 1)
        self.assertIn("mergeMethod: MERGE", gql_calls[0]["query"])
        self.assertNotIn("SQUASH", gql_calls[0]["query"])
        self.assertNotIn("REBASE", gql_calls[0]["query"])

    def test_sync_promote_pr_reuses_existing_open_pr_idempotently(self) -> None:
        calls: list[tuple[str, str, object]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path, payload))
            if method == "GET" and path == "repos/Needdoliprane/ovpt-scribe/compare/main...dev":
                return 200, {"ahead_by": 1, "status": "ahead"}
            if method == "GET" and path.startswith("repos/Needdoliprane/ovpt-scribe/pulls?"):
                return 200, [{"number": 42, "node_id": "PR_node_42"}]
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/labels":
                return 422, {}
            if method == "PATCH" and path.startswith("repos/Needdoliprane/ovpt-scribe/labels/"):
                return 200, {}
            if method == "PATCH" and path == "repos/Needdoliprane/ovpt-scribe/pulls/42":
                return 200, {"number": 42, "node_id": "PR_node_42"}
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/issues/42/labels":
                return 200, []
            if method == "POST" and path == "graphql":
                return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 42}}}}
            raise AssertionError(f"Unexpected REST call: {method} {path}")

        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "promote.md"
            body_f.write_text("updated promote body\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-promote"}):
                with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                    rc = cw.main([
                        "sync-promote-pr",
                        "--api-url", "https://api.github.com",
                        "--repo", "Needdoliprane/ovpt-scribe",
                        "--head", "dev",
                        "--base", "main",
                        "--title", "chore(security): promote dev -> main (CVE-Watch #13)",
                        "--body-file", str(body_f),
                        "--auto-merge", "true",
                    ])
        self.assertEqual(rc, 0)
        self.assertFalse(any(m == "POST" and p == "repos/Needdoliprane/ovpt-scribe/pulls" for m, p, _ in calls))
        self.assertTrue(any(m == "PATCH" and p == "repos/Needdoliprane/ovpt-scribe/pulls/42" for m, p, _ in calls))
        self.assertFalse(any(m == "DELETE" for m, _, _ in calls))
        gql_calls = [p for m, path, p in calls if m == "POST" and path == "graphql"]
        self.assertEqual(len(gql_calls), 1)
        self.assertIn("mergeMethod: MERGE", gql_calls[0]["query"])

    def test_sync_promote_pr_noop_when_dev_equals_main(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path))
            if method == "GET" and path == "repos/Needdoliprane/ovpt-scribe/compare/main...dev":
                return 200, {"ahead_by": 0, "status": "identical"}
            raise AssertionError(f"Unexpected REST call on no-op: {method} {path}")

        with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-promote"}):
            with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                rc = cw.main([
                    "sync-promote-pr",
                    "--api-url", "https://api.github.com",
                    "--repo", "Needdoliprane/ovpt-scribe",
                    "--head", "dev",
                    "--base", "main",
                    "--auto-merge", "true",
                ])
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [("GET", "repos/Needdoliprane/ovpt-scribe/compare/main...dev")])

    def test_sync_promote_pr_fail_closed_and_gql_warning(self) -> None:
        with mock.patch.object(cw, "_gh_rest") as rest_mock:
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-promote"}):
                rc_same = cw.main([
                    "sync-promote-pr",
                    "--repo", "Needdoliprane/ovpt-scribe",
                    "--head", "main",
                    "--base", "main",
                ])
            self.assertEqual(rc_same, 1)
            rest_mock.assert_not_called()

            with mock.patch.dict("os.environ", {"GH_TOKEN": ""}):
                rc_no_tok = cw.main([
                    "sync-promote-pr",
                    "--repo", "Needdoliprane/ovpt-scribe",
                    "--head", "dev",
                    "--base", "main",
                ])
            self.assertEqual(rc_no_tok, 1)
            rest_mock.assert_not_called()

        with self.assertRaises(ValueError):
            cw._enable_pr_auto_merge_graphql("https://api.github.com", "tok", "PR_1", merge_method="FAST_FORWARD")

        def fake_rest_default_method(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            self.assertEqual(method, "POST")
            self.assertEqual(path, "graphql")
            self.assertIn("mergeMethod: MERGE", payload["query"])
            return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 1}}}}

        with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest_default_method):
            self.assertTrue(cw._enable_pr_auto_merge_graphql("https://api.github.com", "tok", "PR_1"))

        def fake_rest_gql_fail(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            if method == "GET" and path.endswith("/compare/main...dev"):
                return 200, {"ahead_by": 1}
            if method == "GET" and "/pulls?" in path:
                return 200, []
            if method == "POST" and path.endswith("/pulls"):
                return 201, {"number": 43, "node_id": "PR_43"}
            if method == "POST" and path == "graphql":
                return 200, {"errors": [{"message": "Auto merge is not allowed"}]}
            return 200, {}

        buf = io.StringIO()
        with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-promote"}):
            with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest_gql_fail):
                with mock.patch("sys.stdout", buf):
                    rc = cw.main([
                        "sync-promote-pr",
                        "--repo", "Needdoliprane/ovpt-scribe",
                        "--head", "dev",
                        "--base", "main",
                        "--auto-merge", "true",
                    ])
        self.assertEqual(rc, 0)
        self.assertIn("::warning::", buf.getvalue())

    def test_sync_pr_and_issue_rest_api_no_gh_cli(self) -> None:
        calls: list[tuple[str, str, object]] = []

        def fake_rest(method: str, api_base: str, path: str, token: str, payload=None, timeout: int = 30):
            calls.append((method, path, payload))
            if method == "GET" and path.startswith("repos/Needdoliprane/ovpt-scribe/pulls?"):
                return 200, []
            if method == "POST" and path.endswith("/labels"):
                return 201, {}
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/pulls":
                return 201, {"number": 88, "node_id": "PR_node_88"}
            if method == "POST" and path == "graphql":
                return 200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 88}}}}
            if method == "GET" and path.startswith("repos/Needdoliprane/ovpt-scribe/issues?"):
                return 200, []
            if method == "POST" and path == "repos/Needdoliprane/ovpt-scribe/issues":
                return 201, {"number": 89}
            return 200, []

        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "pr.md"
            body_f.write_text("body\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok-test"}):
                with mock.patch.object(cw, "_gh_rest", side_effect=fake_rest):
                    rc = cw.main([
                        "sync-pr",
                        "--api-url", "https://api.github.com",
                        "--repo", "Needdoliprane/ovpt-scribe",
                        "--base", "dev",
                        "--head", "sec/cve-watch",
                        "--title", "fix(security): test",
                        "--body-file", str(body_f),
                        "--auto-merge", "true",
                    ])
                    rc_issue = cw.main([
                        "sync-issue",
                        "--api-url", "https://api.github.com",
                        "--repo", "Needdoliprane/ovpt-scribe",
                        "--should-open", "true",
                        "--body-file", str(body_f),
                    ])
            self.assertEqual(rc, 0)
            self.assertEqual(rc_issue, 0)
            self.assertTrue(any(m == "POST" and p == "repos/Needdoliprane/ovpt-scribe/pulls" for m, p, _ in calls))
            gql_calls = [pl for m, p, pl in calls if m == "POST" and p == "graphql"]
            self.assertEqual(len(gql_calls), 1)
            self.assertIn("mergeMethod: SQUASH", gql_calls[0]["query"])
            self.assertTrue(any(m == "POST" and p == "repos/Needdoliprane/ovpt-scribe/issues" for m, p, _ in calls))

    def test_cmd_run_defaults_target_branch_to_dev(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".github/cve-watch.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(json.dumps({
                "images": [], "rust": [], "node": [], "python": [], "pinned_binaries": [],
            }))
            out_dir = root / "out"
            tools_dir = root / "tools"
            with mock.patch.dict("os.environ", {"CVE_TARGET_BRANCH": ""}):
                with mock.patch.object(cw, "scan_repository", return_value=([], {}, [], [])):
                    rc = cw.main([
                        "run",
                        "--config", str(cfg_path),
                        "--repo-root", str(root),
                        "--out-dir", str(out_dir),
                        "--tools-dir", str(tools_dir),
                        "--dry-run",
                    ])
            self.assertEqual(rc, 0)
            report = json.loads((out_dir / "cve-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["target_branch"], "dev")
            self.assertIn("**Branche cible** : `dev`", (out_dir / "cve-summary.md").read_text(encoding="utf-8"))

    def test_alias_deduplication_and_pinned_tools(self) -> None:
        f1 = cw.Finding("RUSTSEC-2026-0050", "cargo-audit", "rust", "Cargo.lock", "foo", "1.0.0", "1.0.1", "HIGH", aliases=["CVE-2026-5050"])
        f2 = cw.Finding("CVE-2026-5050", "trivy-fs", "rust", "Cargo.lock", "foo", "1.0.0", "1.0.1", "CRITICAL")
        merged = cw.deduplicate_findings([f1, f2])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].vuln_id, "CVE-2026-5050")
        self.assertEqual(merged[0].severity, "CRITICAL")
        self.assertEqual(merged[0].scanner, "cargo-audit+trivy-fs")
        for name, spec in cw.PINNED_TOOLS.items():
            self.assertRegex(spec["sha256"], r"^[0-9a-f]{64}$", f"bad sha256 for {name}")
            self.assertTrue(spec["url"].startswith("https://"), f"non-https url for {name}")

    def test_remediate_reverts_when_rescan_ineffective_and_succeeds_when_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            (repo / "req.txt").write_text("demo==1.0.0\n")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            cfg = {"images": [], "rust": [], "node": [], "python": [{"path": "req.txt"}], "pinned_binaries": []}
            finding = cw.Finding("CVE-2026-9999", "pip-audit", "python", "req.txt", "demo", "1.0.0", "1.0.1", "HIGH")
            cw.classify_finding(finding)
            ephem = repo / ".ephem"
            ephem.write_text("")

            with mock.patch.object(cw, "scan_repository", return_value=([finding], {}, [], [])):
                res = cw.remediate_and_rescan(cfg, [finding], repo, repo / ".tools", repo / ".out", ephem)
                self.assertTrue(res["reverted"])
                self.assertEqual((repo / "req.txt").read_text(), "demo==1.0.0\n")

            with mock.patch.object(cw, "scan_repository", return_value=([], {}, [], [])):
                res = cw.remediate_and_rescan(cfg, [finding], repo, repo / ".tools", repo / ".out", ephem)
                self.assertFalse(res["reverted"])
                self.assertEqual(res["after_fixable"], 0)
                self.assertEqual(len(res["fixed_findings"]), 1)
                self.assertEqual((repo / "req.txt").read_text(), "demo==1.0.1\n")

    def test_remediate_handles_missing_binaries_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            cfg = {
                "images": [{"name": "img", "dockerfile": "Dockerfile", "context": "."}],
                "rust": [{"manifest": "Cargo.toml", "lockfile": "Cargo.lock"}],
                "node": [{"lockfile": "package-lock.json", "directory": ".", "manager": "npm"}],
                "python": [],
                "pinned_binaries": [],
            }
            (repo / "Dockerfile").write_text("FROM scratch\n")
            findings = [
                cw.Finding("CVE-1", "trivy-image", "os", "img", "openssl", "1.0", "1.1", "HIGH"),
                cw.Finding("RUSTSEC-1", "cargo-audit", "rust", "Cargo.lock", "foo", "1.0.0", "1.0.1", "HIGH"),
                cw.Finding("GHSA-1", "npm-audit", "npm", "package-lock.json", "bar", "1.0.0", "1.0.1", "HIGH", trusted_compatible=True),
            ]
            for f in findings:
                cw.classify_finding(f)
            ephem = repo / ".ephem"
            ephem.write_text("")
            with mock.patch.object(cw.shutil, "which", return_value=None):
                res = cw.remediate_and_rescan(cfg, findings, repo, repo / ".tools", repo / ".out", ephem)
            self.assertEqual(len(res["failures"]), 3)
            self.assertFalse(res["reverted"])

    def test_current_repo_if_configured(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        if (repo_root / ".github/cve-watch.json").is_file():
            self.assertEqual(cw.validate_repo(repo_root), [])
            cfg = json.loads((repo_root / ".github/cve-watch.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg.get("target_branch"), "dev")
            try:
                import yaml  # type: ignore
            except ImportError:
                return
            for wf in (".github/workflows/cve-watch.yml", ".github/workflows/cve-auto-tag.yml"):
                parsed = yaml.safe_load((repo_root / wf).read_text())
                self.assertIsInstance(parsed, dict)
                for job_name, job in (parsed.get("jobs") or {}).items():
                    self.assertIn(job.get("runs-on"), (cw.EXPECTED_PRIVILEGED_RUNS_ON, "ubuntu-24.04"))
                    steps = job.get("steps") or []
                    self.assertTrue(
                        any(
                            isinstance(s, dict) and "$RUNNER_TEMP/home" in str(s.get("run") or "")
                            for s in steps
                        ),
                        f"{wf}:{job_name} missing CLD-066 $RUNNER_TEMP/home isolation step",
                    )


class TestPersistentToolCache(unittest.TestCase):
    def test_cached_tools_are_rehashed_before_use_never_trusted_by_stamp(self) -> None:
        # CLD-065 : un job antérieur a planté bin/trivy + son témoin, altéré l'archive et planté un venv pip-audit.
        genuine, planted = b"#!/bin/sh\necho genuine\n", b"#!/bin/sh\necho planted\n"

        def tgz(content: bytes) -> bytes:  # archive bien formée : seule l'empreinte épinglée trahit le binaire planté
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                member = tarfile.TarInfo("trivy_0.0.0/trivy")
                member.size = len(content)
                tf.addfile(member, io.BytesIO(content))
            return buf.getvalue()

        served = [tgz(genuine)]
        sha = hashlib.sha256(served[0]).hexdigest()

        def fake_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "curl":
                Path(cmd[cmd.index("-o") + 1]).write_bytes(served[0])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td, \
                mock.patch.dict(cw.PINNED_TOOLS, {"trivy": dict(cw.PINNED_TOOLS["trivy"], sha256=sha)}), \
                mock.patch.object(cw, "run_cmd", side_effect=fake_run) as run:
            tools = Path(td)
            (tools / "bin").mkdir()
            (tools / "bin/trivy").write_bytes(planted)
            (tools / "bin/.trivy.sha256").write_text(sha + "\n")
            (tools / "trivy.download").write_bytes(tgz(planted))
            for _ in range(2):  # re-téléchargement unique, puis archive en cache re-hachée
                self.assertEqual(cw.ensure_pinned_tool("trivy", tools).read_bytes(), genuine)
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["curl"])
            (tools / "bin/trivy").write_bytes(planted)  # archive authentique en cache : seul le binaire persistant est remplacé
            self.assertEqual(cw.ensure_pinned_tool("trivy", tools).read_bytes(), genuine)
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["curl"])

            (tools / "trivy.download").write_bytes(tgz(planted))
            served[0] = tgz(planted)
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                cw.ensure_pinned_tool("trivy", tools)

            served[0], raw_sha = genuine, hashlib.sha256(genuine).hexdigest()  # binaire brut (pnpm) : même règle
            (tools / "bin/pnpm").write_bytes(planted)
            (tools / "bin/.pnpm.sha256").write_text(raw_sha + "\n")
            with mock.patch.dict(cw.PINNED_TOOLS, {"pnpm": dict(cw.PINNED_TOOLS["pnpm"], sha256=raw_sha)}):
                for _ in range(2):
                    self.assertEqual(cw.ensure_pinned_tool("pnpm", tools).read_bytes(), genuine)

            venv_exe = tools / "pip-audit-venv/bin/pip-audit"
            venv_exe.parent.mkdir(parents=True)
            venv_exe.write_bytes(planted)
            (tools / "pip-audit-venv/.version").write_text(cw.PIP_AUDIT_VERSION + "\n")
            run.reset_mock()
            self.assertNotEqual(cw.ensure_pip_audit(tools), venv_exe)
            self.assertIn("venv", run.call_args_list[0].args[0])


class TestResolveRegistryRef(unittest.TestCase):
    def test_resolve_registry_ref_validates_exact_host_and_rejects_injection(self) -> None:
        def fake_http(url: str, headers: dict[str, str] | None = None, timeout: int = 20):
            if url == "https://hub.docker.com/v2/repositories/dolicorp/scribe-bff/tags?page_size=40&ordering=last_updated":
                return 200, {"results": [{"name": "v26.12.22.0"}]}, {}
            if url == "https://hub.docker.com/v2/repositories/library/alpine/tags?page_size=40&ordering=last_updated":
                return 200, {"results": [{"name": "3.23.3"}]}, {}
            if url == "https://ghcr.io/token?service=ghcr.io&scope=repository:ovpt-production/app:pull":
                return 200, {"token": "tok"}, {}
            if url == "https://ghcr.io/v2/ovpt-production/app/tags/list?n=100":
                return 200, {"tags": ["v1.0.0", "v1.2.0"]}, {}
            raise AssertionError(f"Unexpected HTTP call: {url}")

        with mock.patch.object(cw, "http_json", side_effect=fake_http) as http_mock:
            self.assertEqual(
                cw.resolve_registry_ref("docker.io/dolicorp/scribe-bff:auto", ["v"], None, None),
                "docker.io/dolicorp/scribe-bff:v26.12.22.0",
            )
            self.assertEqual(
                cw.resolve_registry_ref("docker.io/alpine:auto", ["3."], None, None),
                "docker.io/library/alpine:3.23.3",
            )
            self.assertEqual(
                cw.resolve_registry_ref("ghcr.io/ovpt-production/app:auto", ["v"], None, None),
                "ghcr.io/ovpt-production/app:v1.2.0",
            )

            http_mock.reset_mock()
            # Hostile / traversal / query-injection repository paths must be rejected without HTTP calls
            for hostile in (
                "docker.io/../evil",
                "docker.io/dolicorp/scribe?foo=bar",
                "docker.io/dolicorp/scribe#frag",
                "docker.io/",
                "ghcr.io/org/../../escape",
                "ghcr.io/org/app?service=evil",
                "ghcr.io/UPPER/App",
            ):
                self.assertIsNone(cw.resolve_registry_ref(hostile, ["v"], None, None), hostile)
            # Non-allowlisted hosts containing docker.io/ghcr.io as substring are never queried as docker.io/ghcr.io
            self.assertEqual(
                cw.resolve_registry_ref("evil.docker.io/dolicorp/app", ["v"], None, None),
                "evil.docker.io/dolicorp/app",
            )
            self.assertEqual(
                cw.resolve_registry_ref("https://evil.test/ghcr.io/org/app", ["v"], None, None),
                "https://evil.test/ghcr.io/org/app",
            )
            http_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()


class TestSupplyChainV2QuarantineAndIsolation(unittest.TestCase):
    def test_build_sanitized_build_env_strips_all_ci_tokens_and_forces_offline(self) -> None:
        dirty = {
            "PATH": "/usr/bin",
            "CARGO_HOME": "/tmp/cargo",
            "DOCKERHUB_TOKEN": "secret-dh",
            "DOCKER_SCOUT_HUB_PASSWORD": "secret-scout",
            "GH_TOKEN": "ghs_secret",
            "GITHUB_TOKEN": "ghs_secret2",
            "CVE_BOT_TOKEN": "ghp_secret",
            "OVPT_APP_PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----",
            "ACTIONS_RUNTIME_TOKEN": "jwt",
        }
        clean = cw.build_sanitized_build_env(dirty)
        self.assertEqual(clean["PATH"], "/usr/bin")
        self.assertEqual(clean["CARGO_HOME"], "/tmp/cargo")
        self.assertEqual(clean["CARGO_NET_OFFLINE"], "true")
        for forbidden in (
            "DOCKERHUB_TOKEN", "DOCKER_SCOUT_HUB_PASSWORD", "GH_TOKEN",
            "GITHUB_TOKEN", "CVE_BOT_TOKEN", "OVPT_APP_PRIVATE_KEY", "ACTIONS_RUNTIME_TOKEN",
        ):
            self.assertNotIn(forbidden, clean)

    def test_detect_quarantined_fixes_flags_young_packages_and_allows_mature(self) -> None:
        now = dt.datetime(2026, 12, 30, 12, 0, tzinfo=dt.timezone.utc)
        young = cw.Finding(
            vuln_id="CVE-2026-0001", ecosystem="rust", target="Cargo.lock",
            package="fresh-crate", installed_version="1.0.0", fixed_version="1.0.1",
            severity="HIGH", scanner="trivy",
        )
        mature = cw.Finding(
            vuln_id="CVE-2026-0002", ecosystem="npm", target="package-lock.json",
            package="old-pkg", installed_version="2.0.0", fixed_version="2.0.1",
            severity="CRITICAL", scanner="npm",
        )
        ts_map = {
            ("rust", "fresh-crate", "1.0.1"): now - dt.timedelta(hours=6),
            ("npm", "old-pkg", "2.0.1"): now - dt.timedelta(hours=120),
        }
        hits = cw.detect_quarantined_fixes(
            [young, mature],
            min_age_hours=72,
            now_utc=now,
            lookup_fn=lambda e, p, v: ts_map.get((e, p, v)),
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["package"], hits[0]["version"]), ("fresh-crate", "1.0.1"))

    def test_sync_pr_blocks_auto_merge_and_applies_review_label_on_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            body_f = Path(td) / "pr.md"
            body_f.write_text(f"{cw.QUARANTINE_MARKER}\nquarantined body\n", encoding="utf-8")
            calls: list[tuple[str, str, Any]] = []

            def fake_rest(method: str, api_base: str, path: str, token: str, payload: Any = None) -> tuple[int, Any]:
                calls.append((method, path, payload))
                if method == "GET" and path.startswith("repos/o/r/pulls?"):
                    return 200, []
                if method == "POST" and path == "repos/o/r/pulls":
                    return 201, {"number": 99, "node_id": "PR_99"}
                return 200, {}

            auto_merge_called = False

            def fake_am(*args: Any, **kwargs: Any) -> bool:
                nonlocal auto_merge_called
                auto_merge_called = True
                return True

            ns = cw.build_parser().parse_args([
                "sync-pr", "--repo", "o/r", "--base", "dev", "--head", "sec/cve-watch",
                "--title", "fix(security): test", "--body-file", str(body_f), "--auto-merge", "true",
            ])
            with mock.patch.dict("os.environ", {"GH_TOKEN": "tok"}), \
                 mock.patch.object(cw, "_gh_rest", side_effect=fake_rest), \
                 mock.patch.object(cw, "_enable_pr_auto_merge_graphql", side_effect=fake_am):
                rc = cw.cmd_sync_pr(ns)
            self.assertEqual(rc, 0)
            self.assertFalse(auto_merge_called)
            label_posts = [p for m, path, p in calls if m == "POST" and path == "repos/o/r/issues/99/labels"]
            self.assertTrue(any(cw.QUARANTINE_LABEL in (p or {}).get("labels", []) for p in label_posts))
