#!/usr/bin/env python3
"""Unit & Negative Mutation Tests (RED -> GREEN -> MUTATION -> RESTORED) for OVPT M327 Gate."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import code_quality_hygiene_gate as gate  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "ci-test@ovpt.test")
    _git(root, "config", "user.name", "OVPT Test")


def _commit_files(root: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", msg)
    return _git(root, "rev-parse", "HEAD")


class CodeQualityHygieneGateTests(unittest.TestCase):
    def test_g1_rust_allow_policy_serde_exemption_and_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {
                    "src/dam.rs": (
                        "#[derive(Deserialize)]\n"
                        "#[serde(deny_unknown_fields)]\n"
                        "struct UploadStartReply {\n"
                        "    upload_id: String,\n"
                        "    #[allow(dead_code)]\n"
                        "    revision: i64,\n"
                        "}\n"
                        "// ALLOW(reason): kept for FFI ABI slot\n"
                        "#[allow(dead_code)]\n"
                        "fn abi_slot() {}\n"
                    ),
                },
                "base clean rust",
            )
            # GREEN: serde deny_unknown_fields + ALLOW(reason) must yield 0 errors
            clean = gate.run_hygiene_gate(root, mode="full", has_rust=True, strict_ratchet=True)
            self.assertEqual(clean["status"], "PASS")
            g1 = next(g for g in clean["gates"] if g["gate"] == "G1")
            self.assertEqual(g1["metrics"]["dead_code_allows"], 0)
            self.assertEqual(g1["metrics"]["justified_serde_deny_unknown_fields"], 1)
            self.assertEqual(g1["metrics"]["justified_allow_comments"], 1)

            # MUTATION (RED): introduce unjustified #[allow(dead_code)] on PR diff
            head = _commit_files(
                root,
                {"src/new_mod.rs": "#[allow(dead_code)]\nfn zombie() {}\n"},
                "mutation dead_code",
            )
            mut = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=head, has_rust=True)
            self.assertEqual(mut["status"], "FAIL")
            self.assertTrue(any(f["rule"] == "rust-unjustified-allow" for g in mut["gates"] for f in g["findings"]))

    def test_g2_frontend_ts_i18n_orphan_and_e2e_anti_complacency_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {
                    "web/package.json": json.dumps({"dependencies": {"react": "^19.0.0", "lucide-react": "^0.500.0"}}),
                    "web/src/main.tsx": "import { Home } from 'lucide-react';\nimport { App } from './App';\nexport const x = [Home, App];\n",
                    "web/src/App.tsx": "export function App() { return t('nav.home'); }\n",
                    "web/src/i18n/fr.json": json.dumps({"nav": {"home": "Accueil"}}),
                    "web/src/i18n/en.json": json.dumps({"nav": {"home": "Home"}}),
                    "web/e2e/smoke.spec.ts": "test('ok', async ({ page }) => { await expect(page.getByRole('button')).toBeVisible(); });\n",
                },
                "base clean front",
            )
            clean = gate.run_hygiene_gate(root, mode="full", has_frontend=True, strict_ratchet=True)
            self.assertEqual(clean["status"], "PASS", clean)

            # MUTATION (RED): @ts-ignore, as any, locale ternary, i18n parity break, orphan file, unused dep, E2E complacency
            head = _commit_files(
                root,
                {
                    "web/package.json": json.dumps({"dependencies": {"react": "^19.0.0", "lucide-react": "^0.500.0", "left-pad": "^1.0.0"}}),
                    "web/src/App.tsx": (
                        "// @ts-ignore\n"
                        "export function App(locale: string, v: unknown) {\n"
                        "  const x = v as any;\n"
                        "  return locale === 'fr' ? 'Bonjour' : 'Hello';\n"
                        "}\n"
                    ),
                    "web/src/orphanHelper.ts": "export const neverImported = 42;\n",
                    "web/src/i18n/fr.json": json.dumps({"nav": {"home": "Accueil", "only_fr": "Seul"}}),
                    "web/e2e/bad.spec.ts": (
                        "test('complacent', async ({ page }) => {\n"
                        "  expect(res.status() < 500).toBeTruthy();\n"
                        "  await _safe_click(page, '#btn');\n"
                        "  await page.locator('#x').click().catch(() => null);\n"
                        "  if (await page.locator('#y').isVisible().catch(() => false)) {}\n"
                        "});\n"
                    ),
                },
                "mutation front & e2e",
            )
            mut = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=head, has_frontend=True)
            self.assertEqual(mut["status"], "FAIL")
            rules = {f["rule"] for g in mut["gates"] for f in g["findings"] if f["severity"] == "error"}
            for expected in (
                "ts-ignore",
                "ts-as-any",
                "i18n-locale-ternary",
                "i18n-parity",
                "frontend-orphan-file",
                "frontend-unused-dep",
                "e2e-status-lt-500",
                "e2e-safe-click",
                "e2e-click-catch",
                "e2e-isvisible-catch",
            ):
                self.assertIn(expected, rules, f"Missing expected rule {expected} in {rules}")

    def test_g3_python_shell_tracked_junk_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(root, {"scripts/ok.py": "print('ok')\n"}, "base py")
            head = _commit_files(root, {"scripts/__pycache__/ok.cpython-312.pyc": "junk"}, "mutation pyc")
            mut = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=head, has_python=True)
            self.assertEqual(mut["status"], "FAIL")
            self.assertTrue(any(f["rule"] == "tracked-junk-file" for g in mut["gates"] for f in g["findings"]))

    def test_g4_pre_ga_clean_slate_blocks_migrations_and_allows_ga_switch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {"migrations/001_init.sql": "CREATE TABLE items (id UUID PRIMARY KEY);\nALTER TABLE items ENABLE ROW LEVEL SECURITY;\n"},
                "base sql",
            )
            # Adding RLS ALTER TABLE on baseline stays GREEN
            rls_head = _commit_files(
                root,
                {"migrations/001_init.sql": "CREATE TABLE items (id UUID PRIMARY KEY);\nALTER TABLE items ENABLE ROW LEVEL SECURITY;\nALTER TABLE items FORCE ROW LEVEL SECURITY;\n"},
                "baseline rls",
            )
            rls_res = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=rls_head, has_sql=True, pre_ga_clean_slate=True)
            self.assertEqual(rls_res["status"], "PASS", rls_res)

            # MUTATION (RED): add 002_compat.sql + ALTER TABLE ADD COLUMN + backfill script
            bad_head = _commit_files(
                root,
                {
                    "migrations/002_add_legacy_col.sql": "ALTER TABLE items ADD COLUMN legacy_name TEXT;\n",
                    "scripts/backfill_legacy_items.py": "print('backfill')\n",
                },
                "mutation sql migration",
            )
            pre_ga = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=rls_head, head_ref=bad_head, has_sql=True, pre_ga_clean_slate=True)
            self.assertEqual(pre_ga["status"], "FAIL")
            rules = {f["rule"] for g in pre_ga["gates"] for f in g["findings"]}
            self.assertIn("pre-ga-incremental-migration", rules)
            self.assertIn("pre-ga-alter-table", rules)
            self.assertIn("pre-ga-backfill-script", rules)

            # GA SWITCH (PRE_GA_CLEAN_SLATE=false): cleanly skips G4 without touching workflow
            ga_mode = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=rls_head, head_ref=bad_head, has_sql=True, pre_ga_clean_slate=False)
            g4 = next(g for g in ga_mode["gates"] if g["gate"] == "G4")
            self.assertEqual(g4["status"], "SKIPPED")

    def test_g5_legacy_artifacts_and_oss_quickstart_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {
                    "README.md": "# Demo OSS\nRun `make quickstart` or `make up`.\n",
                    "Makefile": ".PHONY: help quickstart up\nhelp:\n\t@echo help\nquickstart:\n\t@echo go\nup:\n\t@echo up\n",
                    ".env.example": "APP_PORT=8080\nAPI_KEY=replace-me\n",
                    "compose.yaml": "services:\n  app:\n    image: alpine:3.21\n",
                },
                "base oss",
            )
            ok = gate.run_hygiene_gate(root, mode="full", is_oss_quickstart=True)
            self.assertEqual(ok["status"], "PASS", ok)
            self.assertEqual(ok["summary_metrics"]["oss_quickstart_status"], "PASS")

            # MUTATION (RED): phantom make target, real secret in .env.example, heavy .mp4 & pass2/ dir
            head = _commit_files(
                root,
                {
                    "README.md": "# Demo OSS\nRun `make phantom-target`.\n",
                    ".env.example": "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnopqrstuvwxyz\n",
                    "pass2/demo.mp4": "fake-video",
                },
                "mutation oss & legacy",
            )
            mut = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=head, is_oss_quickstart=True)
            self.assertEqual(mut["status"], "FAIL")
            rules = {f["rule"] for g in mut["gates"] for f in g["findings"] if f["severity"] == "error"}
            self.assertIn("oss-phantom-make-target", rules)
            self.assertIn("oss-env-example-secret", rules)
            self.assertIn("legacy-heavy-or-history-artifact", rules)

    def test_g6_god_file_fat_function_duplication_and_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {
                    "src/small.py": "def ok():\n    return 1\n",
                    ".ovpt-hygiene-ratchet.json": json.dumps({"max": {"god_files_gt_800": 0}}),
                },
                "base g6",
            )
            # MUTATION (RED): new >800-line file + >120-line function + duplicated 18-line block
            dup_block = "\n".join(f"    acc += step_value_{i} * 2" for i in range(18))
            huge_fn = "def monster(step_value_0):\n" + "\n".join(f"    v_{i} = {i}" for i in range(130)) + "\n    return v_0\n"
            pad = "\n".join(f"CONST_{i} = {i}" for i in range(700))
            head = _commit_files(
                root,
                {
                    "src/god_module.py": f"{huge_fn}\ndef a():\n    acc = 0\n{dup_block}\n    return acc\ndef b():\n    acc = 0\n{dup_block}\n    return acc\n{pad}\n",
                },
                "mutation god file & fat fn",
            )
            mut = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=head)
            self.assertEqual(mut["status"], "FAIL")
            rules = {f["rule"] for g in mut["gates"] for f in g["findings"]}
            self.assertIn("god-file-new", rules)
            self.assertIn("fat-function-new", rules)
            self.assertIn("diff-massive-duplication", rules)
            self.assertIn("ratchet-regression-god_files_gt_800", rules)

            # Verify --dry-run exits 0 even when violations exist, while live mode exits 1
            self.assertEqual(gate.main(["--repo-root", str(root), "--mode", "pr-diff", "--base-ref", base, "--head-ref", head]), 1)
            self.assertEqual(gate.main(["--repo-root", str(root), "--mode", "pr-diff", "--base-ref", base, "--head-ref", head, "--dry-run"]), 0)


if __name__ == "__main__":
    unittest.main()
