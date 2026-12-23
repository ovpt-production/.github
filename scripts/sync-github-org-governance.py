#!/usr/bin/env python3
"""OVPT GitHub Enterprise Organization Governance-as-Code (`ovpt-production`).

Idempotent audit & reconciliation of the state-of-the-art GitHub Enterprise security
and operational posture for `ovpt-production` and its 7 product repositories:
  - Org-level least-privilege & security defaults
  - Strict GitHub Actions supply chain (`sha_pinning_required`, `selected` allowlist,
    `read` default token permissions, `all_external_contributors` fork PR approval)
  - 4 CLD-066 Enterprise Runner Groups (`nas-private`, `nas-release-private`,
    `nas-public`, `nas-release-public`) + hardened `Default` group
  - 7 centralized Org Actions Variables (`CI_RUNS_ON`, `CI_RELEASE_RUNS_ON`, `CVE_*`)
  - Enforced Code Security Configuration (`ovpt-enterprise-security-baseline`)
  - 5 Org Rulesets (main/dev protection, main PR-only, immutable v* tags, CalVer vYY.MM.DD.FIX
    tag naming targeted by Custom Property, and push hygiene secrets/size/path guards)
  - 4 Custom Repository Properties (`ci_pool`, `exposure`, `release_train`, `cve_watch`)
  - RBAC Teams (`platform-admins`, `security` [Org Security Managers], `developers`)
  - Repository hygiene (`delete_branch_on_merge`, `allow_auto_merge`, `allow_update_branch`,
    `has_wiki=false`, `has_projects=false`) & fork PR approval on public repos.

Usage:
  python3 -B scripts/ci/sync-github-org-governance.py --audit   # read-only drift check (default)
  python3 -B scripts/ci/sync-github-org-governance.py --apply   # reconcile org settings
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Any

ORG = "ovpt-production"

REPOS: dict[str, dict[str, str]] = {
    "ovpt-aifm":        {"ci_pool": "priv", "exposure": "private-internal", "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
    "ovpt-hector":      {"ci_pool": "priv", "exposure": "private-internal", "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
    "ovpt-dam":         {"ci_pool": "priv", "exposure": "private-internal", "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
    "ovpt-scribe":      {"ci_pool": "priv", "exposure": "private-internal", "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
    "ovtp-ops-console": {"ci_pool": "priv", "exposure": "private-internal", "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
    "ai-guard":         {"ci_pool": "pub",  "exposure": "public-oss",       "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
    "unleash":          {"ci_pool": "pub",  "exposure": "public-oss",       "release_train": "ovpt-calver-7p", "cve_watch": "enabled"},
}

EXPECTED_ORG_VARS: dict[str, str] = {
    "CI_RUNS_ON": '["self-hosted","nas"]',
    "CI_RELEASE_RUNS_ON": '["self-hosted","nas-release"]',
    "CVE_AUTO_MERGE": "true",
    "CVE_AUTO_PROMOTE_MAIN": "true",
    "CVE_AUTO_TAG": "true",
    "CVE_TARGET_BRANCH": "dev",
    "CVE_WATCH_ENABLED": "true",
}

EXPECTED_CUSTOM_PATTERNS: tuple[str, ...] = (
    "OVPT Age Backup Private Key",
    "OVPT OpenBao Token",
)

EXPECTED_PUBLIC_PACKAGES: tuple[str, ...] = (
    "unleash",
    "ai-guard-control",
)

EXPECTED_OIDC_SUB_CLAIMS: list[str] = [
    "repo",
    "context",
    "repository_owner_id",
    "job_workflow_ref",
]

EXPECTED_TEAM_REPOS: dict[str, dict[str, str]] = {
    "platform-admins": {r: "admin" for r in (*REPOS.keys(), ".github")},
    "security": {r: "triage" for r in (*REPOS.keys(), ".github")},
    "developers": {**{r: "push" for r in REPOS.keys()}, ".github": "pull"},
}

ALLOWED_ACTION_PATTERNS: list[str] = [
    "ovpt-production/*",
    "EmbarkStudios/cargo-deny-action@*",
    "Swatinem/rust-cache@*",
    "pnpm/action-setup@*",
]

EXPECTED_RULESETS: tuple[str, ...] = (
    "ovpt-protect-main-and-dev",
    "ovpt-main-via-pr-only",
    "ovpt-immutable-release-tags",
    "ovpt-calver-tag-naming",
    "ovpt-push-hygiene-secrets-and-size",
)

EXPECTED_EVALUATE_OR_ACTIVE_RULESETS: tuple[str, ...] = (
    "ovpt-branch-and-commit-hygiene",
    "ovpt-codeql-merge-gate",
)

EXPECTED_RUNNER_GROUPS: dict[str, bool] = {
    "nas-private": False,
    "nas-release-private": False,
    "nas-public": True,
    "nas-release-public": True,
}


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
        except json.JSONDecodeError:
            data = proc.stdout.strip()
    return proc.returncode, data, proc.stderr.strip()


def audit() -> int:
    fails: list[str] = []
    ok_count = 0

    def check(cond: bool, msg: str) -> None:
        nonlocal ok_count
        if cond:
            ok_count += 1
            print(f"  [PASS] {msg}")
        else:
            fails.append(msg)
            print(f"  [FAIL] {msg}")

    print(f"=== OVPT GitHub Enterprise Governance Audit ({ORG}) ===")

    rc, org, _ = gh_api(f"orgs/{ORG}")
    check(rc == 0 and isinstance(org, dict), f"org {ORG} reachable")
    if isinstance(org, dict):
        check(org.get("two_factor_requirement_enabled") is True, "two_factor_requirement_enabled == true")
        check(org.get("default_repository_permission") == "none", "default_repository_permission == none")
        check(org.get("members_can_create_repositories") is False, "members_can_create_repositories == false")
        check(org.get("members_can_create_pages") is False, "members_can_create_pages == false")
        check(org.get("members_can_fork_private_repositories") is False, "members_can_fork_private_repositories == false")
        check(org.get("secret_scanning_push_protection_enabled_for_new_repositories") is False,
              "org default secret_scanning_push_protection == false (Option D: governed by split public/private configs)")

    rc, ap, _ = gh_api(f"orgs/{ORG}/actions/permissions")
    check(rc == 0 and isinstance(ap, dict) and ap.get("allowed_actions") == "selected" and ap.get("sha_pinning_required") is True,
          "actions/permissions: allowed_actions=selected & sha_pinning_required=true")

    rc, sa, _ = gh_api(f"orgs/{ORG}/actions/permissions/selected-actions")
    check(rc == 0 and isinstance(sa, dict) and sa.get("github_owned_allowed") is True and sa.get("verified_allowed") is True
          and set(ALLOWED_ACTION_PATTERNS).issubset(set(sa.get("patterns_allowed") or [])),
          "selected-actions: github_owned + verified + audited community patterns")

    rc, wf, _ = gh_api(f"orgs/{ORG}/actions/permissions/workflow")
    check(rc == 0 and isinstance(wf, dict) and wf.get("default_workflow_permissions") == "read" and wf.get("can_approve_pull_request_reviews") is False,
          "workflow permissions: default=read & can_approve_pull_request_reviews=false")

    rc, fp, _ = gh_api(f"orgs/{ORG}/actions/permissions/fork-pr-contributor-approval")
    check(rc == 0 and isinstance(fp, dict) and fp.get("approval_policy") == "all_external_contributors",
          "org fork-pr-contributor-approval == all_external_contributors")

    rc, oidc, _ = gh_api(f"orgs/{ORG}/actions/oidc/customization/sub")
    check(rc == 0 and isinstance(oidc, dict) and oidc.get("include_claim_keys") == EXPECTED_OIDC_SUB_CLAIMS,
          f"org OIDC sub claims == {EXPECTED_OIDC_SUB_CLAIMS}")

    rc, vs, _ = gh_api(f"orgs/{ORG}/actions/variables?per_page=100")
    vmap = {v["name"]: v["value"] for v in (vs.get("variables", []) if isinstance(vs, dict) else [])}
    for k, want in EXPECTED_ORG_VARS.items():
        check(vmap.get(k) == want, f"org var {k} == {want}")
    check(bool(vmap.get("OVPT_APP_ID")), "org var OVPT_APP_ID configured for ovpt-automation-bot")

    rc, rgs, _ = gh_api(f"orgs/{ORG}/actions/runner-groups?per_page=100")
    rgmap = {g["name"]: g for g in (rgs.get("runner_groups", []) if isinstance(rgs, dict) else []) if not g.get("inherited")}
    for gname, allow_pub in EXPECTED_RUNNER_GROUPS.items():
        g = rgmap.get(gname)
        check(bool(g) and g.get("allows_public_repositories") is allow_pub and g.get("visibility") == "selected",
              f"runner group {gname} (selected, allows_public={allow_pub})")

    rc, rs, _ = gh_api(f"orgs/{ORG}/rulesets")
    rsmap = {x["name"]: x for x in (rs if isinstance(rs, list) else [])}
    for rname in EXPECTED_RULESETS:
        check(rname in rsmap and rsmap[rname].get("enforcement") == "active", f"ruleset {rname} active")
    for rname in EXPECTED_EVALUATE_OR_ACTIVE_RULESETS:
        enf = rsmap[rname].get("enforcement") if rname in rsmap else None
        check(enf in ("evaluate", "active"), f"ruleset {rname} configured ({enf})")
    if "ovpt-protect-main-and-dev" in rsmap:
        rc_d, rsd, _ = gh_api(f"orgs/{ORG}/rulesets/{rsmap['ovpt-protect-main-and-dev']['id']}")
        check(rc_d == 0 and isinstance(rsd, dict) and rsd.get("bypass_actors") == [],
              "ruleset ovpt-protect-main-and-dev has zero bypass_actors (dev/main deletion impossible)")
    if "ovpt-push-hygiene-secrets-and-size" in rsmap:
        rc_p, rsp, _ = gh_api(f"orgs/{ORG}/rulesets/{rsmap['ovpt-push-hygiene-secrets-and-size']['id']}")
        check(rc_p == 0 and isinstance(rsp, dict) and rsp.get("bypass_actors") == [],
              "ruleset ovpt-push-hygiene-secrets-and-size has zero bypass_actors (no accidental secret/size push)")

    rc, cfgs, _ = gh_api(f"orgs/{ORG}/code-security/configurations")
    cfg_map = {x.get("name"): x for x in (cfgs if isinstance(cfgs, list) else [])}
    pub_c = cfg_map.get("ovpt-public-oss-security")
    priv_c = cfg_map.get("ovpt-private-code-security")
    check(
        bool(pub_c)
        and pub_c.get("enforcement") == "enforced"
        and pub_c.get("code_scanning_default_setup") == "enabled"
        and pub_c.get("secret_scanning_push_protection") == "enabled"
        and pub_c.get("secret_scanning_generic_secrets") == "enabled"
        and pub_c.get("secret_scanning_extended_metadata") == "enabled",
        "code-security config ovpt-public-oss-security enforced ($0 public OSS: CodeQL + full Secret Protection)",
    )
    check(
        bool(priv_c)
        and priv_c.get("enforcement") == "enforced"
        and priv_c.get("advanced_security") == "code_security"
        and priv_c.get("code_scanning_default_setup") == "enabled"
        and priv_c.get("secret_scanning") == "disabled"
        and priv_c.get("secret_scanning_push_protection") == "disabled",
        "code-security config ovpt-private-code-security enforced (Option D: Code Security ON, paid Secret Protection OFF)",
    )

    rc, pats, _ = gh_api(f"orgs/{ORG}/secret-scanning/custom-patterns")
    pat_map = {x["name"]: x for x in (pats if isinstance(pats, list) else [])}
    for pname in EXPECTED_CUSTOM_PATTERNS:
        check(pname in pat_map, f"custom secret scanning pattern '{pname}' present")

    rc, sm, _ = gh_api(f"orgs/{ORG}/security-managers")
    sm_slugs = {t["slug"] for t in (sm if isinstance(sm, list) else [])}
    check("security" in sm_slugs, "team 'security' registered as Org Security Managers")

    for team, want_repos in EXPECTED_TEAM_REPOS.items():
        rc_t, tr, _ = gh_api(f"orgs/{ORG}/teams/{team}/repos?per_page=100")
        got_t = {x["name"]: x.get("role_name") for x in (tr if isinstance(tr, list) else [])}
        # GitHub maps PUT permission 'push' -> role_name 'write', 'pull' -> 'read'
        norm = {"push": "write", "pull": "read", "admin": "admin", "triage": "triage"}
        check(
            rc_t == 0 and all(got_t.get(r) == norm[p] for r, p in want_repos.items()),
            f"team '{team}' RBAC attached to {len(want_repos)}/{len(want_repos)} repos",
        )

    rc, osec, _ = gh_api(f"orgs/{ORG}/actions/secrets?per_page=100")
    sec_names = {s["name"] for s in (osec.get("secrets", []) if isinstance(osec, dict) else [])}
    check("CVE_BOT_TOKEN" in sec_names or "OVPT_APP_PRIVATE_KEY" in sec_names, "org automation secret (OVPT_APP_PRIVATE_KEY / CVE_BOT_TOKEN) configured")
    check("OVPT_APP_PRIVATE_KEY" in sec_names, "org secret OVPT_APP_PRIVATE_KEY configured centrally")

    rc, pkgs, _ = gh_api(f"orgs/{ORG}/packages?package_type=container")
    if rc == 0 and isinstance(pkgs, list):
        pkg_vis = {p["name"]: p.get("visibility") for p in pkgs}
        for pname in EXPECTED_PUBLIC_PACKAGES:
            check(pkg_vis.get(pname) == "public", f"GHCR package '{pname}' visibility == public")

    rc, dgh, _ = gh_api(f"repos/{ORG}/.github")
    check(rc == 0 and isinstance(dgh, dict), f"org community health repo {ORG}/.github present")

    rc, props, _ = gh_api(f"orgs/{ORG}/properties/values?per_page=100")
    pmap = {
        x["repository_name"]: {p["property_name"]: p["value"] for p in x.get("properties", [])}
        for x in (props if isinstance(props, list) else [])
    }
    for repo, want_props in REPOS.items():
        got = pmap.get(repo, {})
        check(all(got.get(k) == v for k, v in want_props.items()), f"custom properties on {repo} match baseline")
        rc_r, rd, _ = gh_api(f"repos/{ORG}/{repo}")
        check(
            rc_r == 0 and isinstance(rd, dict)
            and rd.get("default_branch") == "main"
            and rd.get("delete_branch_on_merge") is True
            and rd.get("allow_auto_merge") is True
            and rd.get("has_wiki") is False
            and rd.get("has_projects") is False,
            f"repo hygiene on {repo} (default=main, delete_branch_on_merge, auto_merge, no wiki/projects)",
        )
        rc_o, od, _ = gh_api(f"repos/{ORG}/{repo}/actions/oidc/customization/sub")
        check(
            rc_o == 0 and isinstance(od, dict) and od.get("use_default") is False
            and od.get("include_claim_keys") == EXPECTED_OIDC_SUB_CLAIMS,
            f"repo {repo} OIDC custom sub active",
        )
        if want_props["exposure"] == "public-oss":
            rc_p, pd, _ = gh_api(f"repos/{ORG}/{repo}/actions/permissions/fork-pr-contributor-approval")
            check(rc_p == 0 and isinstance(pd, dict) and pd.get("approval_policy") == "all_external_contributors",
                  f"public repo {repo} fork PR approval == all_external_contributors")

    # 10. Centralized $0 Secret Guard artifacts in ovpt-production/.github
    for path_rel in ("config/gitleaks.toml", ".github/workflows/secret-scan.yml"):
        rc_f, fd, _ = gh_api(f"repos/{ORG}/.github/contents/{path_rel}")
        check(
            rc_f == 0 and isinstance(fd, dict) and fd.get("type") == "file",
            f".github centralized Secret Guard file present ({path_rel})",
        )

    print(f"\n=== Result: {ok_count} PASS, {len(fails)} FAIL ===")
    return 0 if not fails else 1


def apply_baseline() -> int:
    print(f"=== Reconciling baseline governance on {ORG} ===")
    gh_api(f"orgs/{ORG}", "PATCH", {
        "default_repository_permission": "none",
        "members_can_create_repositories": False,
        "members_can_create_public_repositories": False,
        "members_can_create_private_repositories": False,
        "members_can_create_internal_repositories": False,
        "members_can_create_pages": False,
        "members_can_create_public_pages": False,
        "members_can_create_private_pages": False,
        "members_can_fork_private_repositories": False,
        "dependency_graph_enabled_for_new_repositories": True,
        "dependabot_alerts_enabled_for_new_repositories": True,
        "dependabot_security_updates_enabled_for_new_repositories": False,
        "secret_scanning_enabled_for_new_repositories": False,
        "secret_scanning_push_protection_enabled_for_new_repositories": False,
        "secret_scanning_validity_checks_enabled": False,
    })
    gh_api(f"orgs/{ORG}/actions/permissions", "PUT", {
        "enabled_repositories": "all",
        "allowed_actions": "selected",
        "sha_pinning_required": True,
    })
    gh_api(f"orgs/{ORG}/actions/permissions/selected-actions", "PUT", {
        "github_owned_allowed": True,
        "verified_allowed": True,
        "patterns_allowed": ALLOWED_ACTION_PATTERNS,
    })
    gh_api(f"orgs/{ORG}/actions/permissions/workflow", "PUT", {
        "default_workflow_permissions": "read",
        "can_approve_pull_request_reviews": False,
    })
    gh_api(f"orgs/{ORG}/actions/permissions/fork-pr-contributor-approval", "PUT", {
        "approval_policy": "all_external_contributors",
    })
    gh_api(f"orgs/{ORG}/actions/oidc/customization/sub", "PUT", {
        "include_claim_keys": EXPECTED_OIDC_SUB_CLAIMS,
    })
    for repo in (*REPOS.keys(), ".github"):
        gh_api(f"repos/{ORG}/{repo}/actions/oidc/customization/sub", "PUT", {
            "use_default": False,
            "include_claim_keys": EXPECTED_OIDC_SUB_CLAIMS,
        })
    for repo, props in REPOS.items():
        gh_api(f"repos/{ORG}/{repo}", "PATCH", {
            "default_branch": "main",
            "delete_branch_on_merge": True,
            "allow_auto_merge": True,
            "allow_update_branch": True,
            "has_wiki": False,
            "has_projects": False,
        })
        gh_api(f"orgs/{ORG}/properties/values", "PATCH", {
            "repository_names": [repo],
            "properties": [{"property_name": k, "value": v} for k, v in props.items()],
        })
        if props["exposure"] == "public-oss":
            gh_api(f"repos/{ORG}/{repo}/actions/permissions/fork-pr-contributor-approval", "PUT", {
                "approval_policy": "all_external_contributors",
            })
    for team, rmap in EXPECTED_TEAM_REPOS.items():
        for repo, perm in rmap.items():
            gh_api(f"orgs/{ORG}/teams/{team}/repos/{ORG}/{repo}", "PUT", {"permission": perm})
    return audit()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit or reconcile OVPT GitHub Enterprise governance.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--audit", action="store_true", default=True, help="Read-only compliance audit (default)")
    mode.add_argument("--apply", action="store_true", help="Reconcile core org & repo policies then audit")
    args = parser.parse_args(argv)
    return apply_baseline() if args.apply else audit()


if __name__ == "__main__":
    raise SystemExit(main())
