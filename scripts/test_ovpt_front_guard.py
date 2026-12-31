#!/usr/bin/env python3
"""Exhaustive unit & real `git commit` integration tests for OVPT Front Guard (M330 / M327 Gate G8)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HOOKS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HOOKS_DIR))
import ovpt_front_guard as fg  # noqa: E402


def git(
    cwd: Path,
    *args: str,
    check: bool = False,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "OVPT_"))}
    env.update({
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "OVPT Test",
        "GIT_AUTHOR_EMAIL": "test@ovpt.example",
        "GIT_COMMITTER_NAME": "OVPT Test",
        "GIT_COMMITTER_EMAIL": "test@ovpt.example",
    })
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def init_ovpt_repo(base: Path, name: str = "ovpt-aifm", remote_url: str | None = None) -> Path:
    repo = base / name
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "-q", "-b", "feat/test", check=True)
    git(repo, "config", "core.hooksPath", str(HOOKS_DIR), check=True)
    url = remote_url or f"https://github.com/ovpt-production/{name}.git"
    git(repo, "remote", "add", "origin", url, check=True)

    (repo / "web/src/styles/ovpt-v2").mkdir(parents=True, exist_ok=True)
    (repo / "web/src/i18n/locales").mkdir(parents=True, exist_ok=True)
    (repo / "web/src/components/ui").mkdir(parents=True, exist_ok=True)

    # Include the REAL canonical Direction 1 Light/Dark/Explicit-Light selectors (with `:not([data-theme="dark"])`!)
    (repo / "web/src/styles/ovpt-v2/tokens.css").write_text(
        ":root {\n"
        "  color-scheme: light dark;\n"
        "  --ovpt-canvas: #F8FAFC;\n"
        "  --ovpt-text-primary: #0F172A;\n"
        "  --ovpt-accent: #0F172A;\n"
        "  --ovpt-brand-volt: #E2FA66;\n"
        "}\n"
        "@media (prefers-color-scheme: dark) {\n"
        '  :root:not([data-theme="light"]) {\n'
        "    color-scheme: dark;\n"
        "    --ovpt-canvas: #0B0F14;\n"
        "    --ovpt-text-primary: #F8FAFC;\n"
        "    --ovpt-accent: #E2FA66;\n"
        "    --ovpt-brand-volt: #E2FA66;\n"
        "  }\n"
        "}\n"
        ':root:has(> head > meta[name="color-scheme"][content="light"]):not([data-theme="dark"]),\n'
        '[data-theme="light"] {\n'
        "  color-scheme: light;\n"
        "  --ovpt-canvas: #F8FAFC;\n"
        "  --ovpt-text-primary: #0F172A;\n"
        "  --ovpt-accent: #0F172A;\n"
        "  --ovpt-brand-volt: #E2FA66;\n"
        "}\n"
        ':root[data-theme="dark"] {\n'
        "  color-scheme: dark;\n"
        "  --ovpt-canvas: #0B0F14;\n"
        "  --ovpt-text-primary: #F8FAFC;\n"
        "  --ovpt-accent: #E2FA66;\n"
        "  --ovpt-brand-volt: #E2FA66;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "web/src/i18n/locales/fr.json").write_text(
        json.dumps(
            {
                "common.save": "Enregistrer",
                "common.cancel": "Annuler",
                "common.close": "Fermer",
                "nav.itemsCount": "{{count}} éléments sélectionnés",
                "search.placeholder": "Rechercher un document",
                "json.hint": "Les paramètres doivent être un objet JSON (ex: {}).",
                "settings.profile.save": "Enregistrer le profil",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "web/src/i18n/locales/en.json").write_text(
        json.dumps(
            {
                "common.save": "Save",
                "common.cancel": "Cancel",
                "common.close": "Close",
                "nav.itemsCount": "{{count}} items selected",
                "search.placeholder": "Search a document",
                "json.hint": "Parameters must be a JSON object (e.g. {}).",
                "settings.profile.save": "Save profile",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "web/src/App.tsx").write_text(
        'export function App({ t }: { t: (k: string) => string }) {\n'
        '  return (\n'
        '    <main data-testid="app-main">\n'
        '      <button data-testid="existing-save-btn" type="button">{t("common.save")}</button>\n'
        '    </main>\n'
        '  );\n'
        '}\n',
        encoding="utf-8",
    )
    git(repo, "add", "-A", check=True)
    res = git(repo, "commit", "-m", "chore(init): clean ovpt frontend seed")
    assert res.returncode == 0, f"Seed commit failed: {res.stderr}"
    return repo


class ScopeSafetyAndEscapeHatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m330-test-")
        self.base = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_nubi_path_worktree_and_any_remote_strictly_ignored(self) -> None:
        # 1. Path named `nubi`
        nubi_repo = init_ovpt_repo(self.base, name="nubi", remote_url="https://github.com/ovpt-production/nubi.git")
        (nubi_repo / "web/src/Dirty.tsx").write_text(
            'export const Dirty = () => <button onClick={() => alert("x")} style={{ color: "#ff0000" }}>Sale</button>;\n',
            encoding="utf-8",
        )
        git(nubi_repo, "add", "web/src/Dirty.tsx", check=True)
        res = git(nubi_repo, "commit", "-m", "chore: nubi must never be touched")
        self.assertEqual(res.returncode, 0, f"nubi must be ignored silently: {res.stderr}")

        # 2. Non-origin remote pointing to `nubi` (WARNING 5)
        nubi2 = init_ovpt_repo(self.base, name="other-dir", remote_url="https://github.com/ovpt-production/ovpt-aifm.git")
        git(nubi2, "remote", "add", "upstream", "https://github.com/ovpt-production/nubi-web.git", check=True)
        (nubi2 / "web/src/Dirty.tsx").write_text('export const Dirty = () => <font color="red">Legacy</font>;\n', encoding="utf-8")
        git(nubi2, "add", "web/src/Dirty.tsx", check=True)
        res2 = git(nubi2, "commit", "-m", "chore: nubi secondary remote ignored")
        self.assertEqual(res2.returncode, 0, res2.stderr)

        # 3. Worktree of `nubi` placed outside `/nubi` path (checked via `--git-common-dir`)
        wt_path = self.base / "tmp-wt"
        git(nubi_repo, "worktree", "add", "-q", "-b", "feat/nubi-wt", str(wt_path), check=True)
        self.assertTrue(fg.is_nubi_repo(wt_path))

    def test_non_ovpt_repo_including_third_party_unleash_silently_ignored(self) -> None:
        # Even if directory is named `unleash`, a non-OVPT origin remote must NOT be blocked!
        ext_repo = init_ovpt_repo(self.base, name="unleash", remote_url="https://github.com/Unleash/unleash.git")
        (ext_repo / "web/src/Dirty.tsx").write_text(
            'export const Dirty = () => <button onClick={() => alert("ok")}>Raw</button>;\n',
            encoding="utf-8",
        )
        git(ext_repo, "add", "web/src/Dirty.tsx", check=True)
        res = git(ext_repo, "commit", "-m", "feat: third-party unleash not blocked")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_ro_archives_and_merge_rebase_cherry_pick_skipped(self) -> None:
        repo = init_ovpt_repo(self.base)
        # All 5 RO archive prefixes skipped
        for prefix in (
            "10-contre-audit/a.tsx",
            "astra-63-sealed/b.tsx",
            "archives-zips-sealed/c.tsx",
            "m309-r2-reports/d.tsx",
            "archives-ro-m326-pre-purge/e.tsx",
        ):
            self.assertTrue(fg.is_ignored_path(prefix), f"RO archive not ignored: {prefix}")

        # Non-front fast exit < 500ms
        (repo / "README.md").write_text("# OVPT Docs\n", encoding="utf-8")
        git(repo, "add", "README.md", check=True)
        t0 = time.monotonic()
        self.assertEqual(fg.handle_pre_commit(repo), 0)
        self.assertLess((time.monotonic() - t0) * 1000, 500)

        # MERGE_HEAD / REBASE_HEAD / CHERRY_PICK_HEAD / rebase-merge / rebase-apply
        (repo / "web/src/MergeDirty.tsx").write_text(
            'export const M = () => <button onClick={() => alert("m")}>Bad</button>;\n',
            encoding="utf-8",
        )
        git(repo, "add", "web/src/MergeDirty.tsx", check=True)
        for marker in ("MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "rebase-merge", "rebase-apply"):
            mpath = repo / ".git" / marker
            mpath.write_text("0" * 40 + "\n", encoding="utf-8")
            try:
                self.assertEqual(fg.handle_pre_commit(repo), 0, f"{marker} should skip pre-commit guard")
            finally:
                mpath.unlink(missing_ok=True)

    def test_escape_hatch_same_line_bypass_and_granularity_hardened(self) -> None:
        repo = init_ovpt_repo(self.base)
        # BLOCKER 4: empty allow followed by code on SAME line MUST be rejected!
        bypass_cases = [
            ("web/src/B1.css", "/* ovpt-front-guard-allow: ovpt-colors */ .x { color: #3b82f6; }\n"),
            ("web/src/B2.tsx", 'export const B = () => (\n  {/* ovpt-front-guard-allow: raw-html */} <select data-testid="raw-sel" />\n);\n'),
            ("web/src/B3.html", '<!-- ovpt-front-guard-allow: raw-html --> <marquee>hi</marquee>\n'),
            ("web/src/B4.tsx", '// ovpt-front-guard-allow: raw-html\nexport const A = () => <hr data-testid="sep-line" />;\n'),
        ]
        for rel, content in bypass_cases:
            with self.subTest(rel=rel):
                (repo / rel).write_text(content, encoding="utf-8")
                git(repo, "add", rel, check=True)
                r = git(repo, "commit", "-m", f"fix: bypass attempt {rel}")
                self.assertNotEqual(r.returncode, 0, f"Bypass must be blocked: {content}")
                self.assertIn("GUARD-ALLOW-INVALID", r.stderr)
                git(repo, "reset", "HEAD", "--", rel, check=True)
                (repo / rel).unlink()

        # Valid justification allows ONLY targeted rule, not others
        (repo / "web/src/GoodAllow.tsx").write_text(
            "// ovpt-front-guard-allow: raw-html separateur editorial valide\n"
            'export const A = () => <hr data-testid="sep-line" className="bg-[#3b82f6]" />;\n',
            encoding="utf-8",
        )
        git(repo, "add", "web/src/GoodAllow.tsx", check=True)
        r_part = git(repo, "commit", "-m", "fix: partial allow still blocks colors")
        self.assertNotEqual(r_part.returncode, 0)
        self.assertIn("GUARD-OVPT-COLORS", r_part.stderr)
        self.assertNotIn("GUARD-RAW-HTML", r_part.stderr)
        git(repo, "reset", "HEAD", "--", "web/src/GoodAllow.tsx", check=True)

        (repo / "web/src/GoodAllow.tsx").write_text(
            "// ovpt-front-guard-allow: raw-html separateur editorial valide\n"
            'export const A = () => <hr data-testid="sep-line" />;\n',
            encoding="utf-8",
        )
        git(repo, "add", "web/src/GoodAllow.tsx", check=True)
        self.assertEqual(git(repo, "commit", "-m", "fix: justified allow passes").returncode, 0)

    def test_color_diff_always_and_accented_path_cannot_bypass_ratchet(self) -> None:
        # BLOCKER 5: `color.diff=always` and accented path must NEVER bypass anti-moche checks!
        repo = init_ovpt_repo(self.base)
        git(repo, "config", "color.diff", "always", check=True)
        git(repo, "config", "color.ui", "always", check=True)

        fr_path = repo / "web/src/i18n/locales/fr.json"
        en_path = repo / "web/src/i18n/locales/en.json"
        fr_d = json.loads(fr_path.read_text(encoding="utf-8"))
        en_d = json.loads(en_path.read_text(encoding="utf-8"))
        fr_d["ugly.colorTest"] = "TODO traduire"
        en_d["ugly.colorTest"] = "Clean English"
        fr_path.write_text(json.dumps(fr_d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        en_path.write_text(json.dumps(en_d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        git(repo, "add", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", check=True)
        r_col = git(repo, "commit", "-m", "i18n: ugly under color.diff=always")
        self.assertNotEqual(r_col.returncode, 0, "color.diff=always must not bypass anti-moche check")
        self.assertIn("GUARD-I18N", r_col.stderr)
        git(repo, "reset", "HEAD", "--", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", check=True)

        # Accented filename with bad button MUST be caught
        acc = repo / "web/src/Paramètres.tsx"
        acc.write_text('export const P = ({ t }: any) => <button>{t("common.save")}</button>;\n', encoding="utf-8")
        git(repo, "add", "web/src/Paramètres.tsx", check=True)
        r_acc = git(repo, "commit", "-m", "feat: accented path test")
        self.assertNotEqual(r_acc.returncode, 0)
        self.assertIn("GUARD-TESTID", r_acc.stderr)


class Guard1TestIdTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m330-g1-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_missing_testid_including_after_jsx_comment_expr_apostrophe_regex_and_props(self) -> None:
        # BLOCKER 2, BLOCKER 3 & WARNING 3d regressions
        cases = [
            '<button type="button">{t("common.save")}</button>',
            '<section data-testid="box-root">\n  {/* comment before button */}\n  <button>{t("common.save")}</button>\n</section>',
            '<section data-testid="box-root">\n  {t("common.save")}\n  <button>{t("common.cancel")}</button>\n</section>',
            '<main data-testid="box-root">\n  <span translate="no">L\'OVPT</span>\n  <button>{t("common.save")}</button>\n</main>',
            '(() => { const q = "x".replace(/"/g, ""); return <button>{q}</button>; })()',
            '<p>{t("common.save")} <a href="/docs">{t("common.close")}</a></p>',
            '<Popover trigger={<button>{t("common.save")}</button>} />',
            '<div data-testid="x-root"><span>{t("common.save")}</span><button>{t("common.cancel")}</button></div>',
            '<nav data-testid="crumb-nav"><span>{t("common.save")}</span> / <button>{t("common.cancel")}</button></nav>',
            '<button data-testid>{t("common.save")}</button>',
            '<button data-testid={user.email}>{t("common.save")}</button>',
            '<Button>{t("common.save")}</Button>',
            '<ModalDialog open>{t("common.save")}</ModalDialog>',
        ]
        for idx, jsx in enumerate(cases):
            with self.subTest(idx=idx, jsx=jsx):
                rel = f"web/src/Missing{idx}.tsx"
                (self.repo / rel).write_text(
                    f'export const C = ({{ t, user }}: any) => ({jsx});\n',
                    encoding="utf-8",
                )
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"feat: missing testid {idx}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-TESTID block on: {jsx}")
                self.assertIn("GUARD-TESTID", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

    def test_kebab_case_format_and_pii_enforced(self) -> None:
        bad_ids = [
            'data-testid="SaveBtn"',
            'data-testid="save_btn"',
            'data-testid="single"',
            'data-testid="user-alice@ovpt.fr"',
            'data-testid="item-550e8400-e29b-41d4-a716-446655440000"',
            'data-testid={`user-${user.email}`}',
            'data-testid={`BadPrefix-${id}`}',
        ]
        for idx, attr in enumerate(bad_ids):
            with self.subTest(attr=attr):
                rel = f"web/src/BadId{idx}.tsx"
                (self.repo / rel).write_text(
                    f'export const C = ({{ t, id, user }}: any) => <button {attr}>{{t("common.save")}}</button>;\n',
                    encoding="utf-8",
                )
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"feat: bad id {idx}")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("GUARD-TESTID", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

    def test_multiline_jsx_hidden_input_and_ds_passthrough_allowed(self) -> None:
        (self.repo / "web/src/GoodTags.tsx").write_text(
            'export function Good({ t, items, id }: any) {\n'
            '  return (\n'
            '    <form data-testid="settings-profile-form">\n'
            '      <input type="hidden" name="csrf" value="abc" />\n'
            '      <button\n'
            '        type="button"\n'
            '        className="px-3 border rounded"\n'
            '        onClick={() => items.length > 0}\n'
            '        data-testid={`settings-item-${id}`}\n'
            '      >\n'
            '        {t("common.save")}\n'
            '      </button>\n'
            '      <input type="password" data-testid="login-password-input" />\n'
            '      <button type="button" data-testid={`${id}-close`} aria-label={t("common.close")}>&times;</button>\n'
            '      <Button testId="settings-cancel-btn">{t("common.cancel")}</Button>\n'
            '    </form>\n'
            '  );\n'
            '}\n',
            encoding="utf-8",
        )
        (self.repo / "web/src/components/ui/Button.tsx").write_text(
            'export function Button(props: any) { return <button {...props} />; }\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/GoodTags.tsx", "web/src/components/ui/Button.tsx", check=True)
        r = git(self.repo, "commit", "-m", "feat: valid multiline testids and ds button")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_silent_testid_rename_blocked_and_only_testid_rename_allows_it(self) -> None:
        app = self.repo / "web/src/App.tsx"
        # Broad `testid` allow must NOT bypass silent rename!
        app.write_text(
            'export function App({ t }: { t: (k: string) => string }) {\n'
            '  return (\n'
            '    <main data-testid="app-main">\n'
            '      {/* ovpt-front-guard-allow: testid unrelated reason */}\n'
            '      <button data-testid="renamed-save-btn" type="button">{t("common.save")}</button>\n'
            '    </main>\n'
            '  );\n'
            '}\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/App.tsx", check=True)
        r_block = git(self.repo, "commit", "-m", "refactor: silent rename testid")
        self.assertNotEqual(r_block.returncode, 0)
        self.assertIn("existing-save-btn", r_block.stderr)

        # Explicit `testid-rename` with justification passes
        app.write_text(
            'export function App({ t }: { t: (k: string) => string }) {\n'
            '  return (\n'
            '    <main data-testid="app-main">\n'
            '      {/* ovpt-front-guard-allow: testid-rename migration E2E synchronisee */}\n'
            '      <button data-testid="renamed-save-btn" type="button">{t("common.save")}</button>\n'
            '    </main>\n'
            '  );\n'
            '}\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/App.tsx", check=True)
        r_ok = git(self.repo, "commit", "-m", "refactor: justified testid rename")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)


class Guard2RawHtmlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m330-g2-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_native_popups_including_after_url_regex_blocked_while_ts_signatures_allowed(self) -> None:
        for idx, stmt in enumerate([
            'alert("boom");',
            'window.alert("boom");',
            'confirm("sure?");',
            'window.confirm("sure?");',
            'prompt("name?");',
            'if (/https?:\\/\\//.test(u)) alert("boom");',
        ]):
            with self.subTest(stmt=stmt):
                rel = f"web/src/Popup{idx}.ts"
                (self.repo / rel).write_text(f"export function run(u: string) {{ {stmt} }}\n", encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"feat: popup {idx}")
                self.assertNotEqual(r.returncode, 0, f"Expected popup blocked: {stmt}")
                self.assertIn("GUARD-RAW-HTML", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

        # TS interface method signatures & custom methods + HTML prose `prompt (JSON)` allowed
        (self.repo / "web/src/SafeCalls.ts").write_text(
            "export interface DialogApi {\n"
            "  confirm(message: string): Promise<boolean>;\n"
            "  prompt(title: string): Promise<string | null>;\n"
            "}\n"
            "export function run(toast: any, buildPrompt: any) { toast.alert('ok'); buildPrompt('hi'); }\n",
            encoding="utf-8",
        )
        (self.repo / "web/src/prose.html").write_text("<p>Edit prompt (JSON)</p>\n", encoding="utf-8")
        git(self.repo, "add", "web/src/SafeCalls.ts", "web/src/prose.html", check=True)
        r_ok = git(self.repo, "commit", "-m", "feat: ts signatures and html prose allowed")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

    def test_archaic_tags_raw_bricks_uppercase_html_and_static_inline_styles_blocked(self) -> None:
        bad_snippets = [
            ("web/src/R0.tsx", 'export const R = ({ t }: any) => (<font>{t("common.save")}</font>);'),
            ("web/src/R1.tsx", 'export const R = ({ t }: any) => (<center>{t("common.save")}</center>);'),
            ("web/src/R2.tsx", 'export const R = ({ t }: any) => (<div align="center">{t("common.save")}</div>);'),
            ("web/src/R3.tsx", 'export const R = ({ t }: any) => (<select data-testid="raw-select"><option value="1">1</option></select>);'),
            ("web/src/R4.tsx", 'export const R = ({ t }: any) => (<input type="checkbox" data-testid="raw-check" />);'),
            ("web/src/R5.tsx", 'export const R = ({ t }: any) => (<input type="file" data-testid="raw-file" />);'),
            ("web/src/R6.tsx", 'export const R = ({ t }: any) => (<details><summary>{t("common.save")}</summary></details>);'),
            ("web/src/R7.tsx", 'export const R = ({ t }: any) => (<dialog open>{t("common.save")}</dialog>);'),
            ("web/src/R8.tsx", 'export const R = () => (<hr />);'),
            ("web/src/R9.tsx", 'export const R = () => (<table><tbody><tr><td>42</td></tr></tbody></table>);'),
            ("web/src/R10.tsx", 'export const R = ({ t }: any) => (<div style={{ padding: "12px" }}>{t("common.save")}</div>);'),
            ("web/src/R11.tsx", 'export const R = ({ t }: any) => (<div style={{ padding: "12px" } as React.CSSProperties}>{t("common.save")}</div>);'),
            ("web/src/R12.tsx", 'export const R = ({ t }: any) => (<div style={{ padding: `12px` }}>{t("common.save")}</div>);'),
            ("web/src/R13.html", '<FONT>Legacy</FONT>\n'),
            ("web/src/R14.html", '<SELECT data-testid="up-sel"><OPTION>1</OPTION></SELECT>\n'),
        ]
        for rel, code in bad_snippets:
            with self.subTest(rel=rel):
                (self.repo / rel).write_text(code + "\n", encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"feat: raw {rel}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-RAW-HTML block: {code}")
                self.assertIn("GUARD-RAW-HTML", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

    def test_ds_primitive_hidden_file_input_styled_table_and_computed_css_var_allowed(self) -> None:
        (self.repo / "web/src/CleanRaw.tsx").write_text(
            'export function Clean({ t, pct, x }: any) {\n'
            '  return (\n'
            '    <div>\n'
            '      <input type="file" className="sr-only" data-testid="upload-file-input" />\n'
            '      <table className="ovpt-table"><tbody><tr><td>42</td></tr></tbody></table>\n'
            '      <div style={{ width: `${pct}%`, transform: `translateX(${x}px)`, ["--ovpt-pct" as string]: "50%" }} />\n'
            '      <DropdownMenu.Content align="end">{t("common.save")}</DropdownMenu.Content>\n'
            '    </div>\n'
            '  );\n'
            '}\n',
            encoding="utf-8",
        )
        (self.repo / "web/src/components/ui/Select.tsx").write_text(
            'export function Select(props: any) { return <select {...props} />; }\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/CleanRaw.tsx", "web/src/components/ui/Select.tsx", check=True)
        r = git(self.repo, "commit", "-m", "feat: clean ds primitives and dynamic styles")
        self.assertEqual(r.returncode, 0, r.stderr)


class Guard3OvptColorsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m330-g3-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_hardcoded_hex_tailwind_functions_gradients_fallbacks_and_named_colors_blocked(self) -> None:
        bad_files = [
            ("web/src/Bad.css", ".card { color: #3b82f6; }\n"),
            ("web/src/Bad2.css", ".card { background: #fff; }\n"),
            ("web/src/Bad3.css", ".card { background: rgba(15, 23, 42, 0.5); }\n"),
            ("web/src/Bad4.css", ".card { border-color: oklch(0.7 0.2 120); }\n"),
            ("web/src/Bad5.css", ".card { color: crimson; }\n"),
            ("web/src/Bad6.css", ".card { background: linear-gradient(90deg, red, blue); }\n"),
            ("web/src/Bad7.css", ".card { color: var(--ovpt-text-primary, red); }\n"),
            ("web/src/Bad8.css", ".card { box-shadow: 0 2px 4px red; }\n"),
            ("web/src/Bad9.tsx", 'export const C = () => <div className="bg-[#3b82f6]" />;\n'),
            ("web/src/Bad10.tsx", 'export const C = () => <svg><path fill="red" /></svg>;\n'),
        ]
        for rel, content in bad_files:
            with self.subTest(rel=rel):
                (self.repo / rel).write_text(content, encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"style: bad color {rel}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-OVPT-COLORS block in {rel}")
                self.assertIn("GUARD-OVPT-COLORS", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

    def test_tokens_var_url_hash_canonical_not_dark_and_direction1_freeze(self) -> None:
        # 1. Clean token CSS + `url("/images/white-logo.svg")` + `#accounts` hash passes
        (self.repo / "web/src/Good.css").write_text(
            '#app-root { color: var(--ovpt-text-primary); background: url("/images/white-logo.svg") no-repeat; }\n'
            ".pill { background: color-mix(in srgb, var(--ovpt-brand-volt) 20%, transparent); border-color: currentColor; }\n",
            encoding="utf-8",
        )
        (self.repo / "web/src/GoodLink.tsx").write_text(
            'const HASH = "#accounts";\n'
            'export const L = ({ t }: any) => (\n'
            '  <div data-testid="link-box">\n'
            '    <span>{t("common.save")}</span> // #3b82f6 alert("commented")\n'
            '    <svg><path fill="none" stroke="currentColor" data-testid="status-green-icon" /></svg>\n'
            '    <svg><path fill="currentColor" className="text-white" /></svg>\n'
            '    <a href={HASH} data-testid="top-nav-link">{t("common.save")}</a>\n'
            '  </div>\n'
            ');\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/Good.css", "web/src/GoodLink.tsx", check=True)
        r_ok = git(self.repo, "commit", "-m", "style: direction 1 token usage")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

        # 2. BLOCKER 1: `check --strict` on canonical `tokens.css` (with `:not([data-theme="dark"])` Light block) -> 0 violations!
        rc_tok = fg.handle_check(self.repo, ["web/src/styles/ovpt-v2/tokens.css"], strict=True)
        self.assertEqual(rc_tok, 0, "Canonical tokens.css with :not([data-theme='dark']) Light selector must have 0 violations")

        # 3. Direction 1 freeze blocks hex, short hex, rgb(), and named colors
        tok = self.repo / "web/src/styles/ovpt-v2/tokens.css"
        orig_tok = tok.read_text(encoding="utf-8")
        for bad_val in ("#3B82F6", "#00f", "rgb(59, 130, 246)", "blue"):
            with self.subTest(bad_val=bad_val):
                tok.write_text(orig_tok.replace("#E2FA66", bad_val, 1), encoding="utf-8")
                git(self.repo, "add", "web/src/styles/ovpt-v2/tokens.css", check=True)
                r_drift = git(self.repo, "commit", "-m", f"style: drift volt to {bad_val}")
                self.assertNotEqual(r_drift.returncode, 0, f"Drift to {bad_val} must be blocked")
                self.assertIn("Direction 1", r_drift.stderr)
                git(self.repo, "reset", "HEAD", "--", "web/src/styles/ovpt-v2/tokens.css", check=True)
        tok.write_text(orig_tok, encoding="utf-8")


class Guard4I18nTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m330-g4-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_missing_key_multiline_call_and_parent_object_key_blocked(self) -> None:
        # Multiline `t(\n  "settings.doesNotExist"\n)` MUST be caught
        (self.repo / "web/src/MissingKey.tsx").write_text(
            'export const M = ({ t }: any) => (\n  <p>{t(\n    "settings.doesNotExist"\n  )}</p>\n);\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/MissingKey.tsx", check=True)
        r1 = git(self.repo, "commit", "-m", "feat: missing multiline i18n key")
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn("settings.doesNotExist", r1.stderr)
        git(self.repo, "reset", "HEAD", "--", "web/src/MissingKey.tsx", check=True)
        (self.repo / "web/src/MissingKey.tsx").unlink()

        # Parent object key blocked
        for code, val in (("fr", "Accueil"), ("en", "Home")):
            p = self.repo / f"web/src/i18n/locales/{code}.json"
            d = json.loads(p.read_text(encoding="utf-8"))
            d["nested"] = {"home": val}
            p.write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        (self.repo / "web/src/ObjKey.tsx").write_text(
            'export const O = ({ t }: any) => <p>{t("nested")}</p>;\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", "web/src/ObjKey.tsx", check=True)
        r2 = git(self.repo, "commit", "-m", "feat: parent object key")
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("objet parent", r2.stderr)

    def test_anti_moche_quality_checks_block_all_ugly_values_and_allow_spanish_todo(self) -> None:
        ugly_samples = [
            ("empty", ""),
            ("spaces", "    "),
            ("raw_key", "test.ugly.raw_key"),
            ("dotted_key", "settings.panel.header"),
            ("todo", "TODO translate later"),
            ("fixme", "FIXME broken label"),
            ("tbd", "TBD"),
            ("qmarks", "???"),
            ("lorem", "Lorem ipsum dolor sit amet"),
            ("nan", "Total: NaN"),
            ("obj", "[object Object]"),
            ("mojibake", "ParamÃ¨tres rÃ©seau"),
            ("replacement_char", "Param\ufffdtres"),
            ("unbalanced_ph", "Total {{count}"),
            ("triple_ph", "Total {{{count}}}"),
            ("empty_ph", "Items: {}"),
            ("double_entity", "Chargement&amp;nbsp;..."),
            ("raw_html", "<script>alert(1)</script>"),
        ]
        fr_path = self.repo / "web/src/i18n/locales/fr.json"
        en_path = self.repo / "web/src/i18n/locales/en.json"
        base_fr = json.loads(fr_path.read_text(encoding="utf-8"))
        base_en = json.loads(en_path.read_text(encoding="utf-8"))

        for slug, ugly_val in ugly_samples:
            with self.subTest(slug=slug, ugly_val=ugly_val):
                k = f"test.ugly.{slug}"
                fr_path.write_text(json.dumps({**base_fr, k: ugly_val}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                en_path.write_text(json.dumps({**base_en, k: "Clean English Value"}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                git(self.repo, "add", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", check=True)
                r = git(self.repo, "commit", "-m", f"i18n: ugly {slug}")
                self.assertNotEqual(r.returncode, 0, f"Expected ugly i18n ({slug}={ugly_val!r}) to be blocked")
                self.assertIn("GUARD-I18N", r.stderr)
                git(self.repo, "reset", "HEAD", "--", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", check=True)

        # Spanish `es.json` containing `"Seleccionar todo"` MUST PASS!
        fr_path.write_text(json.dumps(base_fr, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        en_path.write_text(json.dumps(base_en, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        es_path = self.repo / "web/src/i18n/locales/es.json"
        es_data = {
            "common.save": "Guardar todo",
            "common.cancel": "Cancelar",
            "common.close": "Cerrar",
            "nav.itemsCount": "{{count}} elementos seleccionados",
            "search.placeholder": "Buscar un documento",
            "json.hint": "Los parámetros deben ser un objeto JSON (p. ej. {}).",
            "settings.profile.save": "Guardar perfil",
        }
        es_path.write_text(json.dumps(es_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        git(self.repo, "add", "web/src/i18n/locales/es.json", check=True)
        r_es = git(self.repo, "commit", "-m", "i18n: add Spanish locale with lowercase todo")
        self.assertEqual(r_es.returncode, 0, r_es.stderr)

    def test_placeholder_syntax_and_name_parity_n_locales_properties_and_inline_html(self) -> None:
        fr_path = self.repo / "web/src/i18n/locales/fr.json"
        en_path = self.repo / "web/src/i18n/locales/en.json"
        de_path = self.repo / "web/src/i18n/locales/de.json"
        base_fr = json.loads(fr_path.read_text(encoding="utf-8"))
        base_en = json.loads(en_path.read_text(encoding="utf-8"))

        # 1. Placeholder SYNTAX mismatch (`{{count}}` vs `{count}`) MUST be blocked!
        fr_path.write_text(json.dumps({**base_fr, "quota.msg": "{{count}} requêtes"}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        en_path.write_text(json.dumps({**base_en, "quota.msg": "{count} requests"}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        git(self.repo, "add", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", check=True)
        r_ph = git(self.repo, "commit", "-m", "i18n: placeholder syntax mismatch")
        self.assertNotEqual(r_ph.returncode, 0)
        self.assertIn("Parité d'interpolation", r_ph.stderr)
        git(self.repo, "reset", "HEAD", "--", "web/src/i18n/locales/fr.json", "web/src/i18n/locales/en.json", check=True)

        # 2. Incomplete 3rd locale `de.json` blocked; complete `de.json` + Keycloak `.properties` + multi-namespace passes
        fr_path.write_text(json.dumps(base_fr, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        en_path.write_text(json.dumps(base_en, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        de_partial = {"common.save": "Speichern"}
        de_path.write_text(json.dumps(de_partial, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        git(self.repo, "add", "web/src/i18n/locales/de.json", check=True)
        self.assertNotEqual(git(self.repo, "commit", "-m", "i18n: incomplete de").returncode, 0)
        git(self.repo, "reset", "HEAD", "--", "web/src/i18n/locales/de.json", check=True)

        de_full = {
            "common.save": "Speichern",
            "common.cancel": "Abbrechen",
            "common.close": "Schließen",
            "nav.itemsCount": "{{count}} Elemente ausgewählt",
            "search.placeholder": "Dokument suchen",
            "json.hint": "Parameter müssen ein JSON-Objekt sein (z. B. {}).",
            "settings.profile.save": "Profil speichern",
        }
        de_path.write_text(json.dumps(de_full, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        # Keycloak `.properties` + Hector-like extra namespace `web/src/i18n/models/{fr,en}.json`
        (self.repo / "keycloak/messages").mkdir(parents=True, exist_ok=True)
        (self.repo / "keycloak/messages/messages_fr.properties").write_text("loginTitle=Connexion OVPT\n", encoding="utf-8")
        (self.repo / "keycloak/messages/messages_en.properties").write_text("loginTitle=OVPT Sign In\n", encoding="utf-8")
        (self.repo / "web/src/i18n/models").mkdir(parents=True, exist_ok=True)
        (self.repo / "web/src/i18n/models/fr.json").write_text('{"models.title": "Modèles"}\n', encoding="utf-8")
        (self.repo / "web/src/i18n/models/en.json").write_text('{"models.title": "Models"}\n', encoding="utf-8")
        (self.repo / "web/src/ModelsPanel.tsx").write_text(
            'export const M = ({ tm }: any) => <section data-testid="models-panel">{tm("models.title")}</section>;\n',
            encoding="utf-8",
        )
        git(
            self.repo,
            "add",
            "web/src/i18n/locales/de.json",
            "keycloak/messages/messages_fr.properties",
            "keycloak/messages/messages_en.properties",
            "web/src/i18n/models/fr.json",
            "web/src/i18n/models/en.json",
            "web/src/ModelsPanel.tsx",
            check=True,
        )
        r_ok = git(self.repo, "commit", "-m", "i18n: N locales, properties and multi-namespace")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

    def test_fr_en_ternary_hardcoded_after_icon_or_expr_blocked_and_clean_passes(self) -> None:
        # 1. Binary FR/EN ternary blocked
        (self.repo / "web/src/Ternary.tsx").write_text(
            'export const T = ({ locale }: { locale: string }) => <p>{locale === "fr" ? "Bonjour" : "Hello"}</p>;\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/Ternary.tsx", check=True)
        self.assertNotEqual(git(self.repo, "commit", "-m", "feat: ternary").returncode, 0)
        git(self.repo, "reset", "HEAD", "--", "web/src/Ternary.tsx", check=True)
        (self.repo / "web/src/Ternary.tsx").unlink()

        # 2. BLOCKER 6: Hardcoded text AFTER `<Icon />` and AFTER `{count}` MUST be blocked!
        for idx, jsx in enumerate([
            '<button data-testid="save-btn"><SaveIcon /> Enregistrer les modifications</button>',
            '<Popover trigger={<button data-testid="pop-btn">Enregistrer sans i18n</button>} />',
            '<p>{count} éléments trouvés</p>',
            '<input data-testid="search-input" placeholder="Rechercher un dossier" />',
        ]):
            with self.subTest(jsx=jsx):
                rel = f"web/src/Hardcoded{idx}.tsx"
                (self.repo / rel).write_text(
                    f'export const H = ({{ count }}: any) => ({jsx});\n',
                    encoding="utf-8",
                )
                git(self.repo, "add", rel, check=True)
                r_hc = git(self.repo, "commit", "-m", f"feat: hardcoded {idx}")
                self.assertNotEqual(r_hc.returncode, 0, f"Expected GUARD-I18N block on: {jsx}")
                self.assertIn("GUARD-I18N", r_hc.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

        # 3. Clean OVPT Front commit (scoped nested `tr("profile.save")`, `translate(lang, dyn, { status: "active" })`, `&times;`, `&mdash;`, PEM/regex) passes < 2s!
        (self.repo / "web/src/CleanFeature.tsx").write_text(
            'export function CleanFeature({ translate, language, t, dynKey }: any) {\n'
            '  const tr = (key: string) => translate(language, `settings.${key}`);\n'
            '  const label = translate(language, dynKey, { status: "active" });\n'
            '  return (\n'
            '    <section data-testid="clean-feature-panel">\n'
            '      <span translate="no">OVPT · AIFM</span>\n'
            '      <span>&mdash;</span>\n'
            '      <span>{label}</span>\n'
            '      <input data-testid="clean-search-input" placeholder={t("search.placeholder")} />\n'
            '      <input data-testid="clean-regex-input" placeholder="^dept-(.+)$" />\n'
            '      <textarea data-testid="clean-pem-input" placeholder="-----BEGIN CERTIFICATE-----" />\n'
            '      <button data-testid="clean-close-btn" aria-label={t("common.close")}>&times;</button>\n'
            '      <Popover trigger={<button data-testid="clean-pop-btn">{t("common.save")}</button>} />\n'
            '      <button data-testid="clean-save-btn" type="button">{tr("profile.save")}</button>\n'
            '    </section>\n'
            '  );\n'
            '}\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "web/src/CleanFeature.tsx", check=True)
        t0 = time.monotonic()
        r_ok = git(self.repo, "commit", "-m", "feat: clean OVPT component passing all 4 guards")
        elapsed = time.monotonic() - t0
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertLess(elapsed, 2.0, f"Clean pre-commit took {elapsed:.2f}s (> 2.0s)")


if __name__ == "__main__":
    unittest.main()
