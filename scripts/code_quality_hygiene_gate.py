#!/usr/bin/env python3
"""OVPT M327 / M330 / M331 — Permanent Code Quality, Zero Dead Code, Front & Back/E2E Hygiene Gate.

Stdlib-only Python 3.12+ engine powering `.github/workflows/code-quality-hygiene-gate.yml`.
Enforces fail-closed gates (G1..G6 + G8 Front Guard + G9 Back/E2E Static Guard) plus stock ratchet:
  - G1: Rust dead code / unjustified #[allow(dead_code|unused*|clippy::all)] + cargo-machete
  - G2: Frontend TS/TSX dead code, unused npm deps, i18n fr==en parity & GEMINI.md E2E guard
  - G3: Python/Shell hygiene (ruff, shellcheck) + tracked junk ban (.pyc, __pycache__, ._*)
  - G4: Pre-GA Clean-Slate SQL discipline (PRE_GA_CLEAN_SLATE=true)
  - G5: Zero legacy/parasitic history + Open-Source Quick Start positive gate (ai-guard/Unleash)
  - G6: Modularity, anti-God-files (>800 lines), anti-fat-functions (>120 lines) & duplication
  - G8: OVPT Front Guard CI mirror (`ovpt_front_guard.py` — testid, anti-raw-HTML, Direction 1 colors, i18n)
  - G9: OVPT Back/E2E Static Guard CI mirror (`ovpt_back_guard.py` — Rust safety, E2E no-cheat, Pre-GA SQL, debug leaks)

Exit codes:
  0 — PASS (or --dry-run)
  1 — BLOCKING quality/hygiene violation(s) or ratchet regression
  2 — Invalid CLI invocation or unreadable repository
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from hygiene.gate_db_legacy_oss import run_g4_pre_ga_sql, run_g5_legacy_and_oss  # noqa: E402
from hygiene.gate_front_back_guards import run_g8_front_guard, run_g9_back_guard  # noqa: E402
from hygiene.gate_frontend_e2e import run_g2_frontend_e2e  # noqa: E402
from hygiene.gate_modularity import run_g6_modularity  # noqa: E402
from hygiene.gate_rust_py_sh import run_g1_rust, run_g3_python_shell  # noqa: E402
from hygiene.models import (  # noqa: E402
    GateResult,
    RepoContext,
    collect_git_diff,
    git_tracked_files,
)

RATCHET_KEYS: tuple[str, ...] = (
    "dead_code_allows",
    "unused_deps",
    "migrations_count",
    "god_files_gt_800",
    "e2e_anti_complacency_violations",
    "i18n_parity_errors",
)


def _str_bool(val: str | bool | None, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None or val == "":
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def _extract_summary_metrics(gates: list[GateResult]) -> dict[str, Any]:
    merged: dict[str, Any] = {
        "dead_code_allows": 0,
        "unused_deps": -1,
        "migrations_count": 0,
        "god_files_gt_800": 0,
        "e2e_anti_complacency_violations": 0,
        "i18n_parity_errors": 0,
        "oss_quickstart_status": "N/A",
        "front_guard_violations": 0,
        "back_guard_violations": 0,
    }
    for g in gates:
        for k in merged:
            if k in g.metrics:
                merged[k] = g.metrics[k]
    return merged


def evaluate_ratchet(
    metrics: dict[str, Any],
    ratchet_path: Path | None,
    strict_ratchet: bool,
) -> GateResult:
    """Enforce monotonic ratchet ceilings (stock counters may only stay equal or decrease)."""
    res = GateResult("RATCHET", "Verrouillage Ratchet Stock Global")
    if ratchet_path is None or not ratchet_path.is_file():
        res.status = "SKIPPED"
        res.metrics = {"ratchet_file": None, "regressions": 0}
        return res

    try:
        cfg = json.loads(ratchet_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        res.add("ratchet-invalid-json", "error", ratchet_path.name, f"Fichier ratchet illisible: {exc}")
        return res.finalize()

    ceilings = cfg.get("max") if isinstance(cfg.get("max"), dict) else cfg
    regressions = 0
    improvements = 0
    checked: dict[str, dict[str, int]] = {}
    for key in RATCHET_KEYS:
        if key not in ceilings or not isinstance(ceilings[key], int):
            continue
        cur = metrics.get(key)
        if not isinstance(cur, int) or cur < 0:
            continue
        cap = ceilings[key]
        checked[key] = {"current": cur, "max": cap}
        if cur > cap:
            regressions += 1
            res.add(
                f"ratchet-regression-{key}",
                "error",
                ratchet_path.name,
                f"Régression ratchet `{key}`: actuel={cur} > plafond={cap} (le stock ne peut jamais remonter)",
            )
        elif cur < cap:
            improvements += 1
            if strict_ratchet:
                res.add(
                    f"ratchet-tighten-{key}",
                    "warning",
                    ratchet_path.name,
                    f"Ratchet `{key}` amélioré ({cur} < {cap}) — abaisser le plafond dans {ratchet_path.name}",
                )

    res.metrics = {
        "ratchet_file": ratchet_path.name,
        "regressions": regressions,
        "improvements": improvements,
        "checked": checked,
    }
    return res.finalize()


def render_markdown_summary(report: dict[str, Any]) -> str:
    icon_map = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌", "SKIPPED": "⏭️"}
    overall = report["status"]
    dry_note = " *(mode `--dry-run`)*" if report["dry_run"] else ""
    lines = [
        f"## {icon_map.get(overall, 'ℹ️')} OVPT Code Quality & Zero Dead Code Gate — `{overall}`{dry_note}",
        "",
        f"- **Mode** : `{report['mode']}` · **PRE_GA_CLEAN_SLATE** : `{str(report['pre_ga_clean_slate']).lower()}` · **Strict Ratchet** : `{str(report['strict_ratchet']).lower()}`",
        "",
        "| Porte | Contrôle | Statut | Erreurs | Alertes |",
        "| :--- | :--- | :---: | :---: | :---: |",
    ]
    for g in report["gates"]:
        ic = icon_map.get(g["status"], "")
        lines.append(f"| `{g['gate']}` | {g['title']} | {ic} `{g['status']}` | `{g['errors']}` | `{g['warnings']}` |")

    m = report["summary_metrics"]
    lines.extend([
        "",
        "### Indicateurs Qualité (Control Tower)",
        "",
        f"`dead_code_allows={m['dead_code_allows']}` · `unused_deps={m['unused_deps']}` · `migrations_count={m['migrations_count']}` · `god_files_gt_800={m['god_files_gt_800']}` · `e2e_violations={m['e2e_anti_complacency_violations']}` · `g8_front={m['front_guard_violations']}` · `g9_back={m['back_guard_violations']}` · `oss_quickstart={m['oss_quickstart_status']}`",
    ])

    findings = [f for g in report["gates"] for f in g["findings"]]
    if findings:
        lines.extend(["", "### Constats détaillés (top 40)", ""])
        for f in findings[:40]:
            loc = f"`{f['path']}:{f['line']}`" if f["line"] else f"`{f['path']}`"
            badge = "🔴" if f["severity"] == "error" else "🟡"
            lines.append(f"- {badge} **[{f['gate']} · `{f['rule']}`]** {loc} — {f['message']}")
        if len(findings) > 40:
            lines.append(f"- _… et {len(findings) - 40} constat(s) supplémentaire(s) dans le rapport JSON._")
    lines.append("")
    return "\n".join(lines)


def run_hygiene_gate(
    repo_root: Path,
    *,
    mode: str = "pr-diff",
    base_ref: str = "",
    head_ref: str = "HEAD",
    has_rust: bool = False,
    has_frontend: bool = False,
    has_python: bool = False,
    has_sql: bool = False,
    is_oss_quickstart: bool = False,
    pre_ga_clean_slate: bool = True,
    strict_ratchet: bool = False,
    ratchet_file: Path | None = None,
    run_external_tools: bool = False,
    enable_front_guard: bool = True,
    enable_back_guard: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    tracked = git_tracked_files(repo_root)
    added_files: set[str] = set()
    modified_files: set[str] = set()
    added_lines: dict[str, dict[int, str]] = {}
    if mode == "pr-diff" and base_ref:
        added_files, modified_files, added_lines = collect_git_diff(repo_root, base_ref, head_ref)
    elif mode == "pr-diff":
        # Fallback when invoked without base_ref: treat all tracked files as stock check
        mode = "full"

    ctx = RepoContext(
        root=repo_root,
        mode=mode,
        tracked_files=tracked,
        added_files=added_files,
        modified_files=modified_files,
        added_lines=added_lines,
        pre_ga_clean_slate=pre_ga_clean_slate,
        strict_ratchet=strict_ratchet,
        run_external_tools=run_external_tools,
        base_ref=base_ref,
        head_ref=head_ref,
    )

    gates: list[GateResult] = [
        run_g1_rust(ctx, enabled=has_rust),
        run_g2_frontend_e2e(ctx, enabled=has_frontend),
        run_g3_python_shell(ctx, enabled=has_python),
        run_g4_pre_ga_sql(ctx, enabled=has_sql),
        run_g5_legacy_and_oss(ctx, is_oss_quickstart=is_oss_quickstart),
        run_g6_modularity(ctx),
        run_g8_front_guard(ctx, enabled=(has_frontend and enable_front_guard)),
        run_g9_back_guard(ctx, enabled=enable_back_guard),
    ]
    summary_metrics = _extract_summary_metrics(gates)

    resolved_ratchet = ratchet_file
    if resolved_ratchet is None:
        default_rf = repo_root / ".ovpt-hygiene-ratchet.json"
        if default_rf.is_file():
            resolved_ratchet = default_rf
    ratchet_res = evaluate_ratchet(summary_metrics, resolved_ratchet, strict_ratchet)
    gates.append(ratchet_res)

    total_errors = sum(sum(1 for f in g.findings if f.severity == "error") for g in gates)
    total_warnings = sum(sum(1 for f in g.findings if f.severity == "warning") for g in gates)
    overall = "FAIL" if total_errors > 0 else ("WARN" if total_warnings > 0 else "PASS")

    return {
        "schema": "ovpt.code-quality-hygiene.v1",
        "repo_root": str(repo_root),
        "mode": mode,
        "dry_run": dry_run,
        "pre_ga_clean_slate": pre_ga_clean_slate,
        "strict_ratchet": strict_ratchet,
        "status": overall,
        "errors": total_errors,
        "warnings": total_warnings,
        "summary_metrics": summary_metrics,
        "gates": [g.to_dict() for g in gates],
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="OVPT M327 Code Quality, Zero Dead Code & Anti-Legacy Gate")
    p.add_argument("--repo-root", type=Path, default=Path("."))
    p.add_argument("--mode", choices=("pr-diff", "full"), default="pr-diff")
    p.add_argument("--base-ref", default="")
    p.add_argument("--head-ref", default="HEAD")
    p.add_argument("--has-rust", default="false")
    p.add_argument("--has-frontend", default="false")
    p.add_argument("--has-python", default="false")
    p.add_argument("--has-sql", default="false")
    p.add_argument("--is-oss-quickstart", default="false")
    p.add_argument("--pre-ga-clean-slate", default=os.environ.get("PRE_GA_CLEAN_SLATE", "true"))
    p.add_argument("--strict-ratchet", default="false")
    p.add_argument("--enable-front-guard", default="true")
    p.add_argument("--enable-back-guard", default="true")
    p.add_argument("--ratchet-file", type=Path, default=None)
    p.add_argument("--run-external-tools", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--json-out", type=Path, default=None)
    p.add_argument("--summary-out", type=Path, default=None)
    p.add_argument("--github-output", type=Path, default=None)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    repo_root = args.repo_root.resolve()
    if not repo_root.is_dir():
        print(f"ERROR: repo_root does not exist: {repo_root}", file=sys.stderr)
        return 2

    report = run_hygiene_gate(
        repo_root,
        mode=args.mode,
        base_ref=args.base_ref,
        head_ref=args.head_ref,
        has_rust=_str_bool(args.has_rust),
        has_frontend=_str_bool(args.has_frontend),
        has_python=_str_bool(args.has_python),
        has_sql=_str_bool(args.has_sql),
        is_oss_quickstart=_str_bool(args.is_oss_quickstart),
        pre_ga_clean_slate=_str_bool(args.pre_ga_clean_slate, default=True),
        strict_ratchet=_str_bool(args.strict_ratchet),
        ratchet_file=args.ratchet_file,
        run_external_tools=args.run_external_tools,
        enable_front_guard=_str_bool(args.enable_front_guard, default=True),
        enable_back_guard=_str_bool(args.enable_back_guard, default=True),
        dry_run=args.dry_run,
    )

    summary_md = render_markdown_summary(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.summary_out:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(summary_md, encoding="utf-8")
    if args.github_output:
        m = report["summary_metrics"]
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"status={report['status']}\n")
            fh.write(f"errors={report['errors']}\n")
            fh.write(f"warnings={report['warnings']}\n")
            fh.write(f"dead_code_allows={m['dead_code_allows']}\n")
            fh.write(f"unused_deps={m['unused_deps']}\n")
            fh.write(f"migrations_count={m['migrations_count']}\n")
            fh.write(f"god_files_gt_800={m['god_files_gt_800']}\n")
            fh.write(f"oss_quickstart_status={m['oss_quickstart_status']}\n")
            fh.write(f"front_guard_violations={m['front_guard_violations']}\n")
            fh.write(f"back_guard_violations={m['back_guard_violations']}\n")

    print(summary_md)
    if report["errors"] > 0 and not args.dry_run:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
