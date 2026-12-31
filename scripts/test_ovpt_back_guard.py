#!/usr/bin/env python3
"""Exhaustive unit & real `git commit` integration tests for OVPT Back/E2E Guard (M331 / M327 Gate G9)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HOOKS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HOOKS_DIR))
import ovpt_back_guard as bg  # noqa: E402


def git(
    cwd: Path,
    *args: str,
    check: bool = False,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "OVPT_", "PRE_GA_"))}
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

    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "migrations").mkdir(parents=True, exist_ok=True)
    (repo / "web/src").mkdir(parents=True, exist_ok=True)
    (repo / "web/e2e").mkdir(parents=True, exist_ok=True)
    (repo / "backend/scripts").mkdir(parents=True, exist_ok=True)

    (repo / "src/lib.rs").write_text(
        "pub fn add(a: i32, b: i32) -> Result<i32, &'static str> {\n"
        "    Ok(a + b)\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "migrations/001_init.sql").write_text(
        "CREATE TABLE IF NOT EXISTS items (id UUID PRIMARY KEY);\n",
        encoding="utf-8",
    )
    (repo / "web/src/service.ts").write_text(
        "export function fetchHealth(url: string): Promise<Response> {\n"
        "  return fetch(url);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "backend/scripts/worker.py").write_text(
        "def run_job(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    (repo / "web/e2e/smoke.spec.ts").write_text(
        "test('smoke', async ({ page }) => {\n"
        "  const res = await page.request.get('/api/health');\n"
        "  expect(res.status()).toBe(200);\n"
        "  await expect(page.getByTestId('app-main')).toBeVisible();\n"
        "});\n",
        encoding="utf-8",
    )
    git(repo, "add", "-A", check=True)
    res = git(repo, "commit", "-m", "chore(init): clean ovpt backend seed")
    assert res.returncode == 0, f"Seed commit failed: {res.stderr}"
    return repo


class ScopeSafetyAndEscapeHatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m331-scope-")
        self.base = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_nubi_path_worktree_and_any_remote_strictly_ignored(self) -> None:
        # 1. Path named `nubi`
        nubi_repo = init_ovpt_repo(self.base, name="nubi", remote_url="https://github.com/ovpt-production/nubi.git")
        (nubi_repo / "src/dirty.rs").write_text("pub fn f() { Some(1).unwrap(); panic!(\"boom\"); }\n", encoding="utf-8")
        git(nubi_repo, "add", "src/dirty.rs", check=True)
        res = git(nubi_repo, "commit", "-m", "chore: nubi must never be touched")
        self.assertEqual(res.returncode, 0, f"nubi must be silently ignored: {res.stderr}")

        # 2. Secondary remote pointing to `nubi`
        nubi2 = init_ovpt_repo(self.base, name="other-dir", remote_url="https://github.com/ovpt-production/ovpt-aifm.git")
        git(nubi2, "remote", "add", "upstream", "https://github.com/ovpt-production/nubi-api.git", check=True)
        (nubi2 / "src/dirty.rs").write_text("pub fn f() { dbg!(42); }\n", encoding="utf-8")
        git(nubi2, "add", "src/dirty.rs", check=True)
        res2 = git(nubi2, "commit", "-m", "chore: nubi secondary remote ignored")
        self.assertEqual(res2.returncode, 0, res2.stderr)

        # 3. Worktree of `nubi` placed outside `/nubi` path (checked via `--git-common-dir`)
        wt_path = self.base / "tmp-wt"
        git(nubi_repo, "worktree", "add", "-q", "-b", "feat/nubi-wt", str(wt_path), check=True)
        self.assertTrue(bg.is_nubi_repo(wt_path))

    def test_non_ovpt_repo_silently_ignored(self) -> None:
        ext_repo = init_ovpt_repo(self.base, name="unleash", remote_url="https://github.com/Unleash/unleash.git")
        (ext_repo / "src/dirty.rs").write_text("pub fn f() { todo!(); }\n", encoding="utf-8")
        git(ext_repo, "add", "src/dirty.rs", check=True)
        res = git(ext_repo, "commit", "-m", "feat: third-party unleash not blocked")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_ro_archives_merge_rebase_and_fast_non_code_exit(self) -> None:
        repo = init_ovpt_repo(self.base)
        for prefix in (
            "10-contre-audit/a.rs",
            "astra-63-sealed/b.spec.ts",
            "archives-zips-sealed/c.sql",
            "m309-r2-reports/d.py",
            "archives-ro-m326-pre-purge/e.rs",
        ):
            self.assertTrue(bg.is_ignored_path(prefix), f"RO archive not ignored: {prefix}")

        # Fast exit when staging only Markdown/YAML docs (< 50ms typical on local SSD; < 250ms CI-safe bound)
        (repo / "README.md").write_text("# Docs\n", encoding="utf-8")
        git(repo, "add", "README.md", check=True)
        t0 = time.monotonic()
        self.assertEqual(bg.handle_pre_commit(repo), 0)
        elapsed_ms = (time.monotonic() - t0) * 1000
        self.assertLess(elapsed_ms, 250.0, f"No-relevant-files pre-commit took {elapsed_ms:.1f}ms (> 250ms)")

        # MERGE_HEAD / REBASE_HEAD / CHERRY_PICK_HEAD / rebase-merge / rebase-apply
        (repo / "src/merge_dirty.rs").write_text("pub fn m() { Some(1).unwrap(); }\n", encoding="utf-8")
        git(repo, "add", "src/merge_dirty.rs", check=True)
        for marker in ("MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "rebase-merge", "rebase-apply"):
            mpath = repo / ".git" / marker
            mpath.write_text("0" * 40 + "\n", encoding="utf-8")
            try:
                self.assertEqual(bg.handle_pre_commit(repo), 0, f"{marker} must skip pre-commit guard")
            finally:
                mpath.unlink(missing_ok=True)

    def test_escape_hatch_hardening_and_granularity(self) -> None:
        repo = init_ovpt_repo(self.base)
        bad_escapes = [
            ("src/e1.rs", "/* ovpt-back-guard-allow: rust-panic */ pub fn f() { Some(1).unwrap(); }\n"),
            ("src/e2.rs", "// ovpt-back-guard-allow: rust-panic\npub fn f() { Some(1).unwrap(); }\n"),
            ("src/e3.rs", "// ovpt-back-guard-allow: unknown-rule valid justification\npub fn f() {}\n"),
            ("src/e4.rs", "// ovpt-back-guard-allow: rust-panic ok\npub fn f() { Some(1).unwrap(); }\n"),
        ]
        for rel, content in bad_escapes:
            with self.subTest(rel=rel):
                (repo / rel).write_text(content, encoding="utf-8")
                git(repo, "add", rel, check=True)
                r = git(repo, "commit", "-m", f"fix: bad escape {rel}")
                self.assertNotEqual(r.returncode, 0, f"Invalid escape must be blocked: {content}")
                self.assertIn("GUARD-ALLOW-INVALID", r.stderr)
                git(repo, "reset", "HEAD", "--", rel, check=True)
                (repo / rel).unlink()

        # Granular allow: allowing `rust-print` does NOT allow `.unwrap()` on the same line
        (repo / "src/granular.rs").write_text(
            "// ovpt-back-guard-allow: rust-print bootstrap diagnostic exceptionnel\n"
            "pub fn f(v: Option<i32>) { println!(\"{}\", v.unwrap()); }\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/granular.rs", check=True)
        r_part = git(repo, "commit", "-m", "fix: granular scope check")
        self.assertNotEqual(r_part.returncode, 0)
        self.assertIn(".unwrap()", r_part.stderr)
        self.assertNotIn("println!", r_part.stderr)
        git(repo, "reset", "HEAD", "--", "src/granular.rs", check=True)

        # Valid justification for targeted rule passes
        (repo / "src/granular.rs").write_text(
            "// ovpt-back-guard-allow: rust-panic regex compilee a partir d une constante statique\n"
            "pub fn f(v: Option<i32>) -> i32 { v.unwrap() }\n",
            encoding="utf-8",
        )
        git(repo, "add", "src/granular.rs", check=True)
        r_ok = git(repo, "commit", "-m", "fix: justified escape hatch passes")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

        # BLOCKER-4 regressions:
        # 1. Multiline template literal / docstring CANNOT inject an escape hatch
        (repo / "web/src/tmpl_inject.ts").write_text(
            "export const s = `\n"
            "  // ovpt-back-guard-allow: debug-js fake reason inside string\n"
            "`;\n"
            'export const leak = () => console.log("BYPASSED");\n',
            encoding="utf-8",
        )
        git(repo, "add", "web/src/tmpl_inject.ts", check=True)
        r_inj = git(repo, "commit", "-m", "feat: template literal escape injection must fail")
        self.assertNotEqual(r_inj.returncode, 0, "Template literal cannot inject escape hatch")
        self.assertIn("GUARD-NO-DEBUG-LEAK", r_inj.stderr)
        git(repo, "reset", "HEAD", "--", "web/src/tmpl_inject.ts", check=True)
        (repo / "web/src/tmpl_inject.ts").unlink()

        (repo / "backend/scripts/doc_inject.py").write_text(
            '"""\n'
            "# ovpt-back-guard-allow: debug-py fake reason inside docstring\n"
            '"""\n'
            "def f():\n"
            "    breakpoint()\n",
            encoding="utf-8",
        )
        git(repo, "add", "backend/scripts/doc_inject.py", check=True)
        r_py_inj = git(repo, "commit", "-m", "feat: python docstring escape injection must fail")
        self.assertNotEqual(r_py_inj.returncode, 0, "Docstring cannot inject escape hatch")
        self.assertIn("GUARD-NO-DEBUG-LEAK", r_py_inj.stderr)
        git(repo, "reset", "HEAD", "--", "backend/scripts/doc_inject.py", check=True)
        (repo / "backend/scripts/doc_inject.py").unlink()

        # 1b. Single-quoted TSX string containing `<` CANNOT inject an escape hatch (Tour 2 BLOCKER-1)
        (repo / "web/src/tsx_str_inject.tsx").write_text(
            "export const s = '<span> // ovpt-back-guard-allow: debug-js fake bypass';\n"
            'export const leak = () => console.log("BYPASSED");\n',
            encoding="utf-8",
        )
        git(repo, "add", "web/src/tsx_str_inject.tsx", check=True)
        r_tsx_inj = git(repo, "commit", "-m", "feat: tsx single-quoted string with < cannot inject allow")
        self.assertNotEqual(r_tsx_inj.returncode, 0, "Single-quoted TSX string with < cannot inject escape hatch")
        self.assertIn("GUARD-NO-DEBUG-LEAK", r_tsx_inj.stderr)
        git(repo, "reset", "HEAD", "--", "web/src/tsx_str_inject.tsx", check=True)
        (repo / "web/src/tsx_str_inject.tsx").unlink()

        # 2. Homonym `web/e2e/ovpt_back_guard.py` MUST NOT bypass GUARD-E2E-NO-CHEAT!
        (repo / "web/e2e/ovpt_back_guard.py").write_text(
            "def test_x(res):\n    assert res.status_code < 500\n",
            encoding="utf-8",
        )
        git(repo, "add", "web/e2e/ovpt_back_guard.py", check=True)
        r_hom = git(repo, "commit", "-m", "test: homonym e2e bypass attempt")
        self.assertNotEqual(r_hom.returncode, 0, "Homonym filename must not bypass GUARD-E2E-NO-CHEAT")
        self.assertIn("GUARD-E2E-NO-CHEAT", r_hom.stderr)
        git(repo, "reset", "HEAD", "--", "web/e2e/ovpt_back_guard.py", check=True)
        (repo / "web/e2e/ovpt_back_guard.py").unlink()

        # 3. String literal mentioning `ovpt-back-guard-allow` must NOT raise GUARD-ALLOW-INVALID,
        # and Rust lifetime `'a` before inline `// ovpt-back-guard-allow` / `// ALLOW(reason):` MUST work!
        (repo / "web/src/doc_str.ts").write_text(
            'export const HELP = "Use ovpt-back-guard-allow when explicitly justified";\n',
            encoding="utf-8",
        )
        (repo / "src/lifetime_allow.rs").write_text(
            "pub fn get<'a>(v: Option<&'a str>) -> &'a str { v.unwrap() } // ovpt-back-guard-allow: rust-panic invariant statique valide\n"
            "#[allow(dead_code)] // ALLOW(reason): signature FFI conservee\n"
            "pub fn kept<'a>(_x: &'a str) {}\n",
            encoding="utf-8",
        )
        git(repo, "add", "web/src/doc_str.ts", "src/lifetime_allow.rs", check=True)
        r_lt = git(repo, "commit", "-m", "feat: doc string and rust lifetime inline allow pass")
        self.assertEqual(r_lt.returncode, 0, r_lt.stderr)

    def test_color_diff_always_and_accented_filename_cannot_bypass(self) -> None:
        repo = init_ovpt_repo(self.base)
        git(repo, "config", "color.diff", "always", check=True)
        git(repo, "config", "color.ui", "always", check=True)

        acc = repo / "src/paramètres.rs"
        acc.write_text("pub fn bad() { Some(1).unwrap(); }\n", encoding="utf-8")
        git(repo, "add", "src/paramètres.rs", check=True)
        r = git(repo, "commit", "-m", "feat: accented rust file under color.diff=always")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("GUARD-RUST-SAFETY", r.stderr)


class Guard1RustSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m331-g1-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_rust_prod_violations_all_blocked(self) -> None:
        bad_cases = [
            ("unwrap", "pub fn f(x: Option<i32>) -> i32 { x.unwrap() }"),
            ("expect", 'pub fn f(x: Option<i32>) -> i32 { x.expect("boom") }'),
            ("panic", 'pub fn f() { panic!("fatal"); }'),
            ("todo", "pub fn f() { todo!(); }"),
            ("unimplemented", "pub fn f() { unimplemented!(); }"),
            ("dbg", "pub fn f(x: i32) { dbg!(x); }"),
            ("println", 'pub fn f() { println!("hi"); }'),
            ("eprintln", 'pub fn f() { eprintln!("err"); }'),
            ("allow_dead_code", "#[allow(dead_code)]\nfn zombie() {}"),
            ("allow_unused_imports", "#[allow(unused_imports)]\nuse std::fmt;"),
            ("allow_clippy_all", "#[allow(clippy::all)]\npub fn sloppy() {}"),
            ("allow_warnings", "#[allow(warnings)]\npub fn silent() {}"),
            ("bare_allow_reason", "// ALLOW(reason)\n#[allow(dead_code)]\nfn no_motif() {}"),
            ("multiline_allow", "#[allow(\n  dead_code,\n)]\nfn multi() {}"),
            ("escaped_backslash_before_unwrap", 'pub fn f(x: Option<i32>) -> i32 { let _s = "foo\\\\"; x.unwrap() }'),
            (
                "cfg_test_struct_field_followed_by_prod_fn",
                "pub struct Config {\n"
                "    #[cfg(test)]\n"
                "    pub mock_mode: bool,\n"
                "}\n"
                "pub fn prod_handler(x: Option<i32>) -> i32 { x.unwrap() }\n",
            ),
            (
                "cfg_not_test_must_not_be_skipped",
                "#[cfg(not(test))]\n"
                "pub fn prod_only(x: Option<i32>) -> i32 { x.unwrap() }\n",
            ),
            (
                "cfg_not_any_test_must_not_be_skipped",
                '#[cfg(not(any(test, feature = "mock")))]\n'
                "pub fn prod_only_nested(x: Option<i32>) -> i32 { x.unwrap() }\n",
            ),
        ]
        for slug, code in bad_cases:
            with self.subTest(slug=slug):
                rel = f"src/bad_{slug}.rs"
                (self.repo / rel).write_text(code + "\n", encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"feat: rust bad {slug}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-RUST-SAFETY block for {slug}: {code}")
                self.assertIn("GUARD-RUST-SAFETY", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                (self.repo / rel).unlink()

    def test_rust_cfg_test_tracking_braces_in_strings_cli_serde_and_allow_reason_pass(self) -> None:
        # Complex Rust prod file with strings/raw-strings/comments containing fake `.unwrap()` and `{`
        # plus `#[cfg(test)] mod tests { ... }` using `.unwrap()`, `panic!`, `println!`,
        # plus code AFTER `#[cfg(test)]` that stays monitored!
        (self.repo / "src/clean_complex.rs").write_text(
            'use serde::Deserialize;\n'
            '\n'
            '#[derive(Deserialize)]\n'
            '#[serde(deny_unknown_fields)]\n'
            'pub struct WirePayload {\n'
            '    pub id: String,\n'
            '    #[allow(dead_code)]\n'
            '    revision: i64,\n'
            '}\n'
            '\n'
            '// ALLOW(reason): ABI slot kept for FFI compatibility\n'
            '#[allow(dead_code)]\n'
            'fn ffi_slot() {}\n'
            '\n'
            '/// Doc comment mentioning `.unwrap()` and `panic!()` safely.\n'
            'pub fn safe_fn(v: Option<i32>) -> i32 {\n'
            '    let _msg = "never call .unwrap() or dbg!(x) in prod { ";\n'
            '    let _raw = r#"raw string with } and panic!("nope")"#;\n'
            '    let _ch = \'{\';\n'
            '    v.unwrap_or(0)\n'
            '}\n'
            '\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    use super::*;\n'
            '    #[test]\n'
            '    fn test_unwrap_allowed_in_cfg_test() {\n'
            '        let _brace = "}";\n'
            '        assert_eq!(Some(1).unwrap(), 1);\n'
            '        println!("ok in test");\n'
            '        let _x = Some(2).expect("ok in test");\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        # External test file + CLI binary + build.rs
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests/integration.rs").write_text("fn t() { Some(1).unwrap(); panic!(\"ok\"); }\n", encoding="utf-8")
        (self.repo / "src/cldb_100_tests.rs").write_text("fn t() { Some(1).unwrap(); }\n", encoding="utf-8")
        (self.repo / "build.rs").write_text('fn main() { println!("cargo:rerun-if-changed=src"); Some(1).unwrap(); }\n', encoding="utf-8")
        (self.repo / "src/bin").mkdir(parents=True, exist_ok=True)
        (self.repo / "src/bin/ovpt-cli.rs").write_text('fn main() { println!("CLI output ok"); eprintln!("CLI stderr ok"); }\n', encoding="utf-8")

        git(
            self.repo,
            "add",
            "src/clean_complex.rs",
            "tests/integration.rs",
            "src/cldb_100_tests.rs",
            "build.rs",
            "src/bin/ovpt-cli.rs",
            check=True,
        )
        r_ok = git(self.repo, "commit", "-m", "feat: clean rust prod, cfg(test), serde and cli binary")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

        # Ensure prod code AFTER `#[cfg(test)] mod tests;` (semicolon external mod) IS STILL BLOCKED!
        (self.repo / "src/after_ext_mod.rs").write_text(
            "#[cfg(test)]\n"
            "mod tests;\n"
            "pub fn leaked_prod(x: Option<i32>) -> i32 { x.unwrap() }\n",
            encoding="utf-8",
        )
        git(self.repo, "add", "src/after_ext_mod.rs", check=True)
        r_after = git(self.repo, "commit", "-m", "feat: unwrap after cfg(test) mod tests;")
        self.assertNotEqual(r_after.returncode, 0, "Code after `#[cfg(test)] mod tests;` must be checked!")
        self.assertIn("GUARD-RUST-SAFETY", r_after.stderr)
        git(self.repo, "reset", "HEAD", "--", "src/after_ext_mod.rs", check=True)
        (self.repo / "src/after_ext_mod.rs").unlink()

        # Ensure adding `dead_code,` inside an EXISTING multi-line `#[allow(...)]` block is caught in ratchet diff,
        # AND passes when `// ALLOW(reason): ...` is on the opening `#[allow(` line!
        (self.repo / "src/existing_allow.rs").write_text(
            "#[allow(\n"
            "    clippy::too_many_arguments,\n"
            ")]\n"
            "pub fn f() {}\n",
            encoding="utf-8",
        )
        git(self.repo, "add", "src/existing_allow.rs", check=True)
        self.assertEqual(git(self.repo, "commit", "-m", "feat: clean clippy allow").returncode, 0)
        (self.repo / "src/existing_allow.rs").write_text(
            "#[allow(\n"
            "    clippy::too_many_arguments,\n"
            "    dead_code,\n"
            ")]\n"
            "pub fn f() {}\n",
            encoding="utf-8",
        )
        git(self.repo, "add", "src/existing_allow.rs", check=True)
        r_ml = git(self.repo, "commit", "-m", "feat: sneak dead_code into existing multiline allow")
        self.assertNotEqual(r_ml.returncode, 0)
        self.assertIn("GUARD-RUST-SAFETY", r_ml.stderr)
        git(self.repo, "reset", "HEAD", "--", "src/existing_allow.rs", check=True)

        # Justified multiline allow + nested cfg(all(test, not(...))) + multiline serde(deny_unknown_fields) + where clause
        (self.repo / "src/existing_allow.rs").write_text(
            "// ALLOW(reason): contrat FFI conserve pour compatibilite C\n"
            "#[allow(\n"
            "    clippy::too_many_arguments,\n"
            "    dead_code,\n"
            ")]\n"
            "pub fn f() {}\n"
            "#[serde(\n"
            '    rename_all = "camelCase",\n'
            "    deny_unknown_fields,\n"
            ")]\n"
            "pub struct GenericWire<T>\n"
            "where\n"
            "    T: Default,\n"
            "{\n"
            "    #[allow(dead_code)]\n"
            "    rev: T,\n"
            "}\n"
            '#[cfg(all(test, not(feature = "no-tests")))]\n'
            "mod nested_cfg_tests {\n"
            "    fn t() { Some(1).unwrap(); }\n"
            "}\n",
            encoding="utf-8",
        )
        git(self.repo, "add", "src/existing_allow.rs", check=True)
        r_ml_ok = git(self.repo, "commit", "-m", "feat: justified multiline allow, serde where & nested cfg(test)")
        self.assertEqual(r_ml_ok.returncode, 0, r_ml_ok.stderr)

        # Ensure `.unwrap()` inside CLI binary is STILL BLOCKED (only println!/eprintln! calibrated)
        (self.repo / "src/bin/ovpt-cli.rs").write_text(
            'fn main() { println!("ok"); Some(1).unwrap(); }\n',
            encoding="utf-8",
        )
        git(self.repo, "add", "src/bin/ovpt-cli.rs", check=True)
        r_cli_unwrap = git(self.repo, "commit", "-m", "feat: unwrap in cli binary still blocked")
        self.assertNotEqual(r_cli_unwrap.returncode, 0)
        self.assertIn(".unwrap()", r_cli_unwrap.stderr)


class Guard2E2ENoCheatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m331-g2-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_e2e_anti_cheat_patterns_blocked_in_ts_and_py(self) -> None:
        bad_cases = [
            ("web/e2e/t1.spec.ts", "test('a', async ({ page }) => { expect(res.status < 500).toBeTruthy(); });\n"),
            ("web/e2e/t2.spec.ts", "test('a', async ({ page }) => { expect(res.status() < 500).toBeTruthy(); });\n"),
            ("web/e2e/t3.spec.ts", "test('a', async ({ page }) => { expect(res.statusCode < 500).toBeTruthy(); });\n"),
            ("web/e2e/t4.spec.ts", "test('a', async ({ page }) => { expect(res.status()).toBeLessThan(500); });\n"),
            ("web/e2e/t5.spec.ts", "test('a', async ({ page }) => { await _safe_click(page, '#btn'); });\n"),
            ("web/e2e/t6.spec.ts", "test('a', async ({ page }) => { await page.locator('#x').click().catch(() => null); });\n"),
            ("web/e2e/t7.spec.ts", "test('a', async ({ page }) => {\n  await page.locator('#x').click()\n    .catch(() => null);\n});\n"),
            ("web/e2e/t8.spec.ts", "test('a', async ({ page }) => { if (await page.locator('#y').isVisible().catch(() => false)) {} });\n"),
            ("web/e2e/t9.spec.ts", "test('a', async ({ page }) => { await page.locator('#z').fill('a').catch(() => {}); });\n"),
            ("web/e2e/t9b.spec.ts", "test('a', async ({ page }) => { await page.locator('#z').fill(getVal()).catch(() => null); });\n"),
            ("web/e2e/t9c.spec.ts", "test('a', async ({ page }) => {\n  await page.locator('#z').click({\n    timeout: 3000,\n  }).catch(() => null);\n});\n"),
            ("web/e2e/t9e.spec.ts", "test('a', async ({ page }) => { await page.locator('#z').click()?.catch(() => null); });\n"),
            ("web/e2e/t9d.spec.ts", "test('a', async ({ page }) => {\n  // Fill form without submitting LLM tokens\n  await page.locator('#z').fill('hello');\n});\n"),
            ("web/e2e/t10.spec.ts", "test('a', async ({ page }) => {\n  await page.route('**/api/v1/items', (r) => r.fulfill({ status: 200 }));\n});\n"),
            ("web/e2e/t10b.spec.ts", "test('a', async ({ page }) => {\n  await page.route(/\\/v1\\/items/, (r) => r.fulfill({ status: 200 }));\n});\n"),
            ("web/e2e/fixtures.ts", "export async function setup(page: any) {\n  await page.route('**/api/auth', (r: any) => r.fulfill({ status: 200 }));\n}\n"),
            ("scripts/verify-live-e2e.py", "def run(page):\n    try:\n        page.click('#submit')\n    except Exception:\n        pass\n"),
            ("scripts/verify-live2-e2e.py", "def run(res):\n    assert res.status_code < 500\n"),
        ]
        for rel, content in bad_cases:
            with self.subTest(rel=rel):
                fp = self.repo / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"test: cheat {rel}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-E2E-NO-CHEAT block on {rel}")
                self.assertIn("GUARD-E2E-NO-CHEAT", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                fp.unlink()

    def test_e2e_calibrated_mock_suite_and_cleanup_finally_allowed(self) -> None:
        # Calibrated hermetic/mocked suite may use `page.route('/api/...')`,
        # and teardown `finally: cleanup.close()` is allowed in Python E2E
        (self.repo / "tests/ci-e2e-mocked").mkdir(parents=True, exist_ok=True)
        (self.repo / "tests/ci-e2e-mocked/hermetic.spec.ts").write_text(
            "test('hermetic', async ({ page }) => {\n"
            "  await page.route('**/api/health', (r) => r.fulfill({ status: 200, body: '{}' }));\n"
            "  await expect(page.getByTestId('app-main')).toBeVisible();\n"
            "});\n",
            encoding="utf-8",
        )
        (self.repo / "web/e2e/mock-direct.spec.ts").write_text(
            "test('mock', async ({ page }) => {\n"
            "  await page.route('**/api/doc', (r) => r.fulfill({ status: 200 }));\n"
            "});\n",
            encoding="utf-8",
        )
        (self.repo / "scripts").mkdir(exist_ok=True)
        (self.repo / "scripts/verify-clean-e2e.py").write_text(
            "def run(browser, page, res):\n"
            '    page.click("#submit")  # never assert status < 500 here\n'
            "    assert res.status_code == 200\n"
            "    try:\n"
            "        assert True\n"
            "    # ovpt-back-guard-allow: e2e-swallow sonde optionnelle documentee pour test escape hatch\n"
            "    except TimeoutError:\n"
            "        pass\n"
            "    finally:\n"
            "        try:\n"
            "            browser.close()\n"
            "        except Exception:\n"
            "            pass\n",
            encoding="utf-8",
        )
        git(
            self.repo,
            "add",
            "tests/ci-e2e-mocked/hermetic.spec.ts",
            "web/e2e/mock-direct.spec.ts",
            "scripts/verify-clean-e2e.py",
            check=True,
        )
        r = git(self.repo, "commit", "-m", "test: calibrated mock route and finally cleanup allowed")
        self.assertEqual(r.returncode, 0, r.stderr)


class Guard3PreGaSqlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m331-g3-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pre_ga_blocks_incremental_migrations_and_backfills_and_respects_ga_flag(self) -> None:
        for rel in (
            "migrations/002_add_users.sql",
            "migrations/003_indexes.sql",
            "sql/V2__legacy_col.sql",
            "sql/V002__zero_padded.sql",
            "sql/V1.2__decimal.sql",
            "migrations/20261231120000_alter_items.sql",
            "scripts/backfill_legacy_orders.py",
        ):
            with self.subTest(rel=rel):
                fp = self.repo / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("-- incremental\nSELECT 1;\n", encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"db: add {rel}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-PRE-GA-SQL block for {rel}")
                self.assertIn("GUARD-PRE-GA-SQL", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                fp.unlink()

        # Baseline edits (`001_init.sql`, `schema.sql`), fixtures (`tests/002_fixture.sql`) PASS
        (self.repo / "migrations/001_init.sql").write_text(
            "CREATE TABLE IF NOT EXISTS items (id UUID PRIMARY KEY, label TEXT NOT NULL);\n",
            encoding="utf-8",
        )
        (self.repo / "tests").mkdir(exist_ok=True)
        (self.repo / "tests/002_fixture.sql").write_text("INSERT INTO items VALUES ('00000000-0000-0000-0000-000000000001', 'a');\n", encoding="utf-8")
        git(self.repo, "add", "migrations/001_init.sql", "tests/002_fixture.sql", check=True)
        self.assertEqual(git(self.repo, "commit", "-m", "db: update baseline and test fixture").returncode, 0)

        # When OVPT_GA_RELEASED=1, incremental migration 002_*.sql is allowed
        (self.repo / "migrations/002_ga_release.sql").write_text("CREATE TABLE ga_ok (id INT);\n", encoding="utf-8")
        git(self.repo, "add", "migrations/002_ga_release.sql", check=True)
        r_ga = git(self.repo, "commit", "-m", "db: ga migration", extra_env={"OVPT_GA_RELEASED": "1"})
        self.assertEqual(r_ga.returncode, 0, r_ga.stderr)


class Guard4NoDebugLeakAndRealGitIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="m331-g4-")
        self.repo = init_ovpt_repo(Path(self.tmp.name))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_js_and_python_debug_leaks_blocked_while_tests_cli_and_logger_allowed(self) -> None:
        bad_cases = [
            ("web/src/a.ts", "export function f(x: number) { console.log(x); }\n"),
            ("web/src/a_re.ts", 'export function f(u: string) { if (/foo"bar/.test(u)) console.log(u); }\n'),
            ("web/src/jsx_apostrophe.tsx", 'export const C = () => {\n  const el = <span translate="no">L\'état est prêt</span>;\n  console.log("LEAK");\n  return el;\n};\n'),
            ("web/src/jsx_close_tag.tsx", 'export const C = () => <p translate="no"><span>a</span>{console.log("LEAK")}<span>b</span></p>;\n'),
            ("web/src/tmpl_expr.ts", 'export const f = (fn: any) => { const s = `a ${fn("`")} b`; console.log(s); };\n'),
            ("web/src/b.tsx", "export function f() { debugger; return 1; }\n"),
            ("backend/scripts/p1.py", "def f():\n    breakpoint()\n"),
            ("backend/scripts/p2.py", "import pdb\ndef f():\n    pdb.set_trace()\n"),
            ("backend/scripts/p3.py", "import ipdb\ndef f():\n    ipdb.set_trace()\n"),
            ("backend/scripts/p4.py", "from pdb import set_trace as st\ndef f():\n    st()\n"),
            ("backend/scripts/p5.py", "from builtins import breakpoint as bp\ndef f():\n    bp()\n"),
            ("backend/scripts/p6.py", "from pdb import *\ndef f():\n    set_trace()\n"),
            ("backend/scripts/p7.py", "import pdb\ndef f():\n    pdb.Pdb().set_trace()\n"),
        ]
        for rel, content in bad_cases:
            with self.subTest(rel=rel):
                fp = self.repo / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                git(self.repo, "add", rel, check=True)
                r = git(self.repo, "commit", "-m", f"debug: leak {rel}")
                self.assertNotEqual(r.returncode, 0, f"Expected GUARD-NO-DEBUG-LEAK block for {rel}")
                self.assertIn("GUARD-NO-DEBUG-LEAK", r.stderr)
                git(self.repo, "reset", "HEAD", "--", rel, check=True)
                fp.unlink()

        # Allowed: dedicated logger, CLI script, unit test, console.warn, comments/strings
        (self.repo / "web/src/logger.ts").write_text("export const log = (m: string) => console.log(m);\n", encoding="utf-8")
        (self.repo / "scripts").mkdir(exist_ok=True)
        (self.repo / "scripts/cli-tool.mjs").write_text("#!/usr/bin/env node\nconsole.log('cli ok');\n", encoding="utf-8")
        (self.repo / "web/src/service.test.ts").write_text("console.log('test ok');\n", encoding="utf-8")
        (self.repo / "web/src/clean.ts").write_text(
            'export function ok() {\n'
            '  // console.log("commented")\n'
            '  const s = "console.log(1); debugger;";\n'
            '  console.warn(s);\n'
            '}\n',
            encoding="utf-8",
        )
        (self.repo / "web/src/clean_doc.tsx").write_text(
            "export const doc = '<span>Example: console.log(\"ok\")</span>';\n",
            encoding="utf-8",
        )
        (self.repo / "backend/scripts/clean.py").write_text(
            'def ok():\n'
            '    msg = "never leave breakpoint() or pdb.set_trace()"\n'
            '    return msg\n',
            encoding="utf-8",
        )
        git(
            self.repo,
            "add",
            "web/src/logger.ts",
            "scripts/cli-tool.mjs",
            "web/src/service.test.ts",
            "web/src/clean.ts",
            "web/src/clean_doc.tsx",
            "backend/scripts/clean.py",
            check=True,
        )
        r_ok = git(self.repo, "commit", "-m", "feat: clean logger, cli, tests and comments")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

    def test_real_git_commit_in_tmp_m331_git_test_4of4_blocked_clean_fast_and_zero_test_runner_exec(self) -> None:
        # Mechanically prove ZERO execution of cargo/vitest/playwright/pytest during pre-commit
        # by placing poison shims (exit 99) at the front of PATH!
        with tempfile.TemporaryDirectory(prefix="m331-git-test-") as td:
            base = Path(td)
            poison_bin = base / "poison-bin"
            poison_bin.mkdir()
            for tool in ("cargo", "vitest", "playwright", "pytest", "npm", "pnpm"):
                shim = poison_bin / tool
                shim.write_text("#!/bin/sh\necho POISON_TEST_RUNNER_EXECUTED >&2\nexit 99\n", encoding="utf-8")
                shim.chmod(shim.stat().st_mode | stat.S_IXUSR)

            repo = init_ovpt_repo(base, name="ovpt-hector")
            poison_env = {"PATH": f"{poison_bin}:{os.environ.get('PATH', '')}"}

            # 4/4 dirty commits (1 per guard) MUST be blocked without ever invoking any poison runner
            dirty_4 = [
                ("GUARD-RUST-SAFETY", "src/dirty_rust.rs", "pub fn x(v: Option<u8>) -> u8 { v.unwrap() }\n"),
                ("GUARD-E2E-NO-CHEAT", "web/e2e/dirty.spec.ts", "test('x', async () => { expect(res.status() < 500).toBe(true); });\n"),
                ("GUARD-PRE-GA-SQL", "migrations/002_dirty.sql", "CREATE TABLE bad (id INT);\n"),
                ("GUARD-NO-DEBUG-LEAK", "web/src/dirty.ts", "export const x = () => { console.log('leak'); };\n"),
            ]
            for expected_rule, rel, content in dirty_4:
                fp = repo / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                git(repo, "add", rel, check=True, extra_env=poison_env)
                r = git(repo, "commit", "-m", f"feat: dirty {expected_rule}", extra_env=poison_env)
                self.assertNotEqual(r.returncode, 0, f"{expected_rule} should block commit")
                self.assertIn(expected_rule, r.stderr)
                self.assertNotIn("POISON_TEST_RUNNER_EXECUTED", r.stderr)
                git(repo, "reset", "HEAD", "--", rel, check=True, extra_env=poison_env)
                fp.unlink()

            # Clean multi-language commit MUST pass in < 1.5s with 0 poison execution
            (repo / "src/clean_ok.rs").write_text("pub fn ok(v: Option<u8>) -> u8 { v.unwrap_or(0) }\n", encoding="utf-8")
            (repo / "web/e2e/clean.spec.ts").write_text("test('ok', async ({ page }) => { await expect(page.getByTestId('x')).toBeVisible(); });\n", encoding="utf-8")
            (repo / "migrations/001_init.sql").write_text("CREATE TABLE IF NOT EXISTS items (id UUID PRIMARY KEY, name TEXT);\n", encoding="utf-8")
            (repo / "web/src/clean_ok.ts").write_text("export const ok = (x: number) => x + 1;\n", encoding="utf-8")
            git(repo, "add", "src/clean_ok.rs", "web/e2e/clean.spec.ts", "migrations/001_init.sql", "web/src/clean_ok.ts", check=True, extra_env=poison_env)
            t0 = time.monotonic()
            r_clean = git(repo, "commit", "-m", "feat: clean backend+e2e+sql+ts commit", extra_env=poison_env)
            elapsed = time.monotonic() - t0
            self.assertEqual(r_clean.returncode, 0, r_clean.stderr)
            self.assertNotIn("POISON_TEST_RUNNER_EXECUTED", r_clean.stderr)
            self.assertLess(elapsed, 1.5, f"Clean git commit took {elapsed:.2f}s (> 1.5s budget)")

    def test_pr_diff_mode_for_ci_gate_g9(self) -> None:
        base_sha = git(self.repo, "rev-parse", "HEAD", check=True).stdout.strip()
        (self.repo / "src/ci_mut.rs").write_text("pub fn boom() { panic!(\"ci\"); }\n", encoding="utf-8")
        git(self.repo, "add", "src/ci_mut.rs", check=True)
        # Simulate local `--no-verify` bypass!
        git(self.repo, "commit", "--no-verify", "-m", "feat: bypassed local hook", check=True)
        head_sha = git(self.repo, "rev-parse", "HEAD", check=True).stdout.strip()

        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HOOKS_DIR / "ovpt_back_guard.py"),
                "pr-diff",
                "--base-ref",
                base_sha,
                "--head-ref",
                head_sha,
                "--repo-root",
                str(self.repo),
                "--json",
            ],
            text=True,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertTrue(any(v["rule"] == "GUARD-RUST-SAFETY" for v in payload["violations"]))


if __name__ == "__main__":
    unittest.main()
