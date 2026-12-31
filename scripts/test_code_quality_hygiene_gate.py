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
    _git(root, "config", "core.hooksPath", "/dev/null")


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

    def test_g8_front_guard_pr_diff_red_green_mutation_and_has_frontend_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {
                    "web/src/styles/ovpt-v2/tokens.css": (
                        ":root {\n"
                        "  --ovpt-canvas: #F8FAFC;\n"
                        "  --ovpt-text-primary: #0F172A;\n"
                        "  --ovpt-accent: #0F172A;\n"
                        "  --ovpt-brand-volt: #E2FA66;\n"
                        "}\n"
                    ),
                    "web/src/i18n/locales/fr.json": json.dumps({"common.save": "Enregistrer"}, ensure_ascii=False) + "\n",
                    "web/src/i18n/locales/en.json": json.dumps({"common.save": "Save"}, ensure_ascii=False) + "\n",
                    "web/src/App.tsx": (
                        'export function App({ t }: { t: (k: string) => string }) {\n'
                        '  return <main data-testid="app-main"><button data-testid="save-btn" type="button">{t("common.save")}</button></main>;\n'
                        '}\n'
                    ),
                },
                "base clean front g8",
            )

            # GREEN: clean PR diff passes G8; has_frontend=False skips G8
            clean_head = _commit_files(
                root,
                {
                    "web/src/Panel.tsx": (
                        'export function Panel({ t }: { t: (k: string) => string }) {\n'
                        '  return <section data-testid="panel-root"><button data-testid="panel-save-btn" type="button">{t("common.save")}</button></section>;\n'
                        '}\n'
                    ),
                },
                "green front pr",
            )
            green = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=clean_head, has_frontend=True)
            g8_green = next(g for g in green["gates"] if g["gate"] == "G8")
            self.assertEqual(g8_green["status"], "PASS", g8_green)
            self.assertEqual(green["summary_metrics"]["front_guard_violations"], 0)

            skipped = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=base, head_ref=clean_head, has_frontend=False)
            g8_skip = next(g for g in skipped["gates"] if g["gate"] == "G8")
            self.assertEqual(g8_skip["status"], "SKIPPED")

            # MUTATION (RED): simulates local `--no-verify` bypass caught server-side by G8
            mut_head = _commit_files(
                root,
                {
                    "web/src/Dirty.tsx": (
                        'export function Dirty({ t }: { t: (k: string) => string }) {\n'
                        '  return (\n'
                        '    <div className="bg-[#3b82f6]">\n'
                        '      <font>Raw</font>\n'
                        '      <button onClick={() => alert("x")}>{t("missing.key")}</button>\n'
                        '    </div>\n'
                        '  );\n'
                        '}\n'
                    ),
                    "web/src/i18n/locales/fr.json": json.dumps({"common.save": "Enregistrer", "bad.lbl": "TODO traduire"}, ensure_ascii=False) + "\n",
                    "web/src/i18n/locales/en.json": json.dumps({"common.save": "Save", "bad.lbl": "Clean label"}, ensure_ascii=False) + "\n",
                },
                "mutation dirty front bypassed locally",
            )
            red = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=clean_head, head_ref=mut_head, has_frontend=True)
            self.assertEqual(red["status"], "FAIL")
            g8_red = next(g for g in red["gates"] if g["gate"] == "G8")
            self.assertEqual(g8_red["status"], "FAIL")
            g8_rules = {f["rule"] for f in g8_red["findings"] if f["severity"] == "error"}
            for expected in ("GUARD-TESTID", "GUARD-RAW-HTML", "GUARD-OVPT-COLORS", "GUARD-I18N"):
                self.assertIn(expected, g8_rules, f"G8 missing {expected} in {g8_rules}")

            # RESTORED (GREEN)
            restored_head = _commit_files(
                root,
                {
                    "web/src/Dirty.tsx": (
                        'export function Dirty({ t }: { t: (k: string) => string }) {\n'
                        '  return <div data-testid="clean-box"><button data-testid="clean-save-btn" type="button">{t("common.save")}</button></div>;\n'
                        '}\n'
                    ),
                    "web/src/i18n/locales/fr.json": json.dumps({"common.save": "Enregistrer", "bad.lbl": "Libellé propre"}, ensure_ascii=False) + "\n",
                },
                "restored clean front",
            )
            restored = gate.run_hygiene_gate(root, mode="pr-diff", base_ref=clean_head, head_ref=restored_head, has_frontend=True)
            g8_restored = next(g for g in restored["gates"] if g["gate"] == "G8")
            self.assertEqual(g8_restored["status"], "PASS", g8_restored)

    def test_g9_back_guard_pr_diff_red_green_mutation_and_pre_ga_switch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            base = _commit_files(
                root,
                {
                    "src/lib.rs": "pub fn ok(v: Option<i32>) -> i32 { v.unwrap_or(0) }\n",
                    "migrations/001_init.sql": "CREATE TABLE items (id UUID PRIMARY KEY);\n",
                    "web/src/api.ts": "export const ping = () => fetch('/api/health');\n",
                    "web/e2e/live.spec.ts": "test('ok', async ({ page }) => { await expect(page.getByTestId('x')).toBeVisible(); });\n",
                    "backend/job.py": "def run(x: int) -> int:\n    return x + 1\n",
                },
                "base clean back g9",
            )

            # GREEN: Rust cfg(test) unwrap + baseline SQL edit stay PASS
            clean_head = _commit_files(
                root,
                {
                    "src/lib.rs": (
                        "pub fn ok(v: Option<i32>) -> i32 { v.unwrap_or(0) }\n"
                        "#[cfg(test)]\n"
                        "mod tests {\n"
                        "    #[test]\n"
                        "    fn t() { assert_eq!(Some(1).unwrap(), 1); }\n"
                        "}\n"
                    ),
                    "migrations/001_init.sql": "CREATE TABLE items (id UUID PRIMARY KEY, label TEXT);\n",
                },
                "green back pr",
            )
            green = gate.run_hygiene_gate(
                root,
                mode="pr-diff",
                base_ref=base,
                head_ref=clean_head,
                has_rust=True,
                has_sql=True,
                has_python=True,
                pre_ga_clean_slate=True,
            )
            g9_green = next(g for g in green["gates"] if g["gate"] == "G9")
            self.assertEqual(g9_green["status"], "PASS", g9_green)
            self.assertEqual(green["summary_metrics"]["back_guard_violations"], 0)

            # MUTATION (RED): simulates local `--no-verify` bypass across all 4 G9 guards
            mut_head = _commit_files(
                root,
                {
                    "src/bad.rs": "#[allow(dead_code)]\npub fn crash(v: Option<i32>) -> i32 { v.unwrap() }\n",
                    "web/e2e/cheat.spec.ts": (
                        "test('cheat', async ({ page }) => {\n"
                        "  await page.route('**/api/v1/items', (r) => r.fulfill({ status: 200 }));\n"
                        "  expect(res.status() < 500).toBeTruthy();\n"
                        "  if (await page.locator('#a').isVisible().catch(() => false)) {}\n"
                        "});\n"
                    ),
                    "migrations/002_incremental.sql": "CREATE TABLE legacy (id INT);\n",
                    "web/src/leak.ts": "export const leak = () => { console.log('oops'); debugger; };\n",
                    "backend/leak.py": "def dbg():\n    breakpoint()\n",
                },
                "mutation dirty back bypassed locally",
            )
            red = gate.run_hygiene_gate(
                root,
                mode="pr-diff",
                base_ref=clean_head,
                head_ref=mut_head,
                has_rust=True,
                has_frontend=True,
                has_python=True,
                has_sql=True,
                pre_ga_clean_slate=True,
            )
            self.assertEqual(red["status"], "FAIL")
            g9_red = next(g for g in red["gates"] if g["gate"] == "G9")
            self.assertEqual(g9_red["status"], "FAIL")
            g9_rules = {f["rule"] for f in g9_red["findings"] if f["severity"] == "error"}
            for expected in ("GUARD-RUST-SAFETY", "GUARD-E2E-NO-CHEAT", "GUARD-PRE-GA-SQL", "GUARD-NO-DEBUG-LEAK"):
                self.assertIn(expected, g9_rules, f"G9 missing {expected} in {g9_rules}")

            # PRE_GA_CLEAN_SLATE=false switches off GUARD-PRE-GA-SQL cleanly on migration-only PR
            ga_mig_head = _commit_files(
                root,
                {"migrations/003_ga_only.sql": "CREATE TABLE ga_ok (id INT);\n"},
                "ga migration",
            )
            ga_res = gate.run_hygiene_gate(
                root,
                mode="pr-diff",
                base_ref=mut_head,
                head_ref=ga_mig_head,
                has_sql=True,
                pre_ga_clean_slate=False,
            )
            g9_ga = next(g for g in ga_res["gates"] if g["gate"] == "G9")
            self.assertEqual(g9_ga["status"], "PASS", g9_ga)

    def test_g8_g9_ci_parity_testid_rename_utf8_accents_git_mv_and_nubi_isolation(self) -> None:
        # 1. Silent `data-testid` rename + UTF-8 accented paths + `git mv` SQL migration in CI PR diff
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            _git(root, "config", "core.quotePath", "true")
            base = _commit_files(
                root,
                {
                    "web/src/i18n/locales/fr.json": json.dumps({"common.save": "Enregistrer"}, ensure_ascii=False) + "\n",
                    "web/src/i18n/locales/en.json": json.dumps({"common.save": "Save"}, ensure_ascii=False) + "\n",
                    "web/src/App.tsx": (
                        'export function App({ t }: { t: (k: string) => string }) {\n'
                        '  return <button data-testid="existing-save-btn" type="button">{t("common.save")}</button>;\n'
                        '}\n'
                    ),
                    "migrations/draft.sql": "CREATE TABLE draft (id INT);\n",
                },
                "base parity",
            )
            # Rename testid silently + add UTF-8 accented dirty Front/Rust files + `git mv` draft.sql -> 002_données.sql
            (root / "web/src/App.tsx").write_text(
                'export function App({ t }: { t: (k: string) => string }) {\n'
                '  return <button data-testid="renamed-save-btn" type="button">{t("common.save")}</button>;\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "web/src/Paramètres.tsx").write_text(
                'export const P = ({ t }: any) => <button>{t("common.save")}</button>;\n',
                encoding="utf-8",
            )
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / "src/paramètres.rs").write_text("pub fn bad() { Some(1).unwrap(); }\n", encoding="utf-8")
            _git(root, "mv", "migrations/draft.sql", "migrations/002_données.sql")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "mutation rename + utf8 accents")
            head = _git(root, "rev-parse", "HEAD")

            res = gate.run_hygiene_gate(
                root,
                mode="pr-diff",
                base_ref=base,
                head_ref=head,
                has_rust=True,
                has_frontend=True,
                has_sql=True,
                pre_ga_clean_slate=True,
            )
            self.assertEqual(res["status"], "FAIL")
            g8 = next(g for g in res["gates"] if g["gate"] == "G8")
            g9 = next(g for g in res["gates"] if g["gate"] == "G9")
            g8_paths = {f["path"] for f in g8["findings"]}
            g8_msgs = " ".join(f["message"] for f in g8["findings"])
            self.assertIn("web/src/Paramètres.tsx", g8_paths, g8)
            self.assertIn("existing-save-btn", g8_msgs, g8)
            g9_by_rule = {(f["rule"], f["path"]) for f in g9["findings"]}
            self.assertIn(("GUARD-RUST-SAFETY", "src/paramètres.rs"), g9_by_rule, g9)
            self.assertIn(("GUARD-PRE-GA-SQL", "migrations/002_données.sql"), g9_by_rule, g9)

        # 2. Strict `nubi` isolation on G8 & G9
        with tempfile.TemporaryDirectory() as td:
            nubi_root = Path(td) / "nubi"
            nubi_root.mkdir()
            _init_git_repo(nubi_root)
            _git(nubi_root, "remote", "add", "origin", "https://github.com/ovpt-production/nubi.git")
            b = _commit_files(nubi_root, {"README.md": "# nubi\n"}, "init nubi")
            h = _commit_files(
                nubi_root,
                {
                    "web/src/Dirty.tsx": 'export const D = () => <button onClick={() => alert("x")}>Raw</button>;\n',
                    "src/dirty.rs": "pub fn crash() { Some(1).unwrap(); }\n",
                },
                "dirty nubi",
            )
            nubi_res = gate.run_hygiene_gate(nubi_root, mode="pr-diff", base_ref=b, head_ref=h, has_frontend=True, has_rust=True)
            self.assertEqual(next(g for g in nubi_res["gates"] if g["gate"] == "G8")["status"], "SKIPPED")
            self.assertEqual(next(g for g in nubi_res["gates"] if g["gate"] == "G9")["status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
