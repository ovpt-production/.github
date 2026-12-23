#!/usr/bin/env python3
"""Idempotent sync for GitHub Projects v2 org board 'OVPT Control Tower' (stdlib only).

Uses GitHub GraphQL API with ovpt-automation-bot (`organization_projects: write`):
  1. Finds or creates org Project v2 `OVPT Control Tower` (private to ovpt-production).
  2. Ensures single-select fields `Product` (8 repos) and `Track` (Security/Release/Feature/Governance).
  3. Syncs all open PRs and open Issues from all 8 repos into the board and sets their fields.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from typing import Any

ORG = "ovpt-production"
PROJECT_TITLE = "OVPT Control Tower"
REPOS = (
    "ovpt-aifm",
    "ovpt-hector",
    "ovpt-dam",
    "ovpt-scribe",
    "ovtp-ops-console",
    "ai-guard",
    "unleash",
    ".github",
)

PRODUCT_OPTIONS = [
    {"name": r, "color": "BLUE", "description": f"{ORG}/{r}"} for r in REPOS
]
TRACK_OPTIONS = [
    {"name": "Security / CVE-Watch", "color": "RED", "description": "CVE-Watch, CodeQL, Dependabot, Secret Guard"},
    {"name": "Release / Promote", "color": "PURPLE", "description": "dev -> main promotion, CalVer release train"},
    {"name": "Feature / Fix", "color": "GREEN", "description": "Product features, bug fixes, reliability"},
    {"name": "Governance", "color": "GRAY", "description": "Org rulesets, CI, .github workflows"},
]


def classify_track(repo: str, title: str, labels: list[str]) -> str:
    low_t = title.lower()
    low_l = {lb.lower() for lb in labels}
    if repo == ".github" or "governance" in low_t:
        return "Governance"
    if (
        "cve" in low_t
        or "security" in low_t
        or "codeql" in low_t
        or "dependabot" in low_t
        or "secret" in low_t
        or bool(low_l & {"security", "cve-watch", "automated-cve", "dependencies"})
    ):
        return "Security / CVE-Watch"
    if "release" in low_t or "promote" in low_t or "dev to main" in low_t or "dev -> main" in low_t:
        return "Release / Promote"
    return "Feature / Fix"


def gql(query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"query": query}
    if variables:
        payload["variables"] = variables
    proc = subprocess.run(
        ["gh", "api", "graphql", "--input", "-"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"GraphQL failed: {proc.stderr.strip() or proc.stdout.strip()}")
    parsed = json.loads(proc.stdout)
    if parsed.get("errors"):
        raise RuntimeError(f"GraphQL errors: {parsed['errors']}")
    return parsed["data"]


def rest_get(endpoint: str) -> Any:
    proc = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return []
    return json.loads(proc.stdout) if proc.stdout.strip() else []


def ensure_project(org: str, title: str) -> dict[str, Any]:
    data = gql(
        """
        query($org: String!) {
          organization(login: $org) {
            id
            projectsV2(first: 20) {
              nodes { id number title url closed }
            }
          }
        }
        """,
        {"org": org},
    )
    org_id = data["organization"]["id"]
    for p in data["organization"]["projectsV2"]["nodes"]:
        if p and p["title"] == title and not p["closed"]:
            return p
    created = gql(
        """
        mutation($ownerId: ID!, $title: String!) {
          createProjectV2(input: {ownerId: $ownerId, title: $title}) {
            projectV2 { id number title url }
          }
        }
        """,
        {"ownerId": org_id, "title": title},
    )
    return created["createProjectV2"]["projectV2"]


def ensure_single_select_field(project_id: str, name: str, options: list[dict[str, str]]) -> tuple[str, dict[str, str]]:
    data = gql(
        """
        query($pid: ID!) {
          node(id: $pid) {
            ... on ProjectV2 {
              fields(first: 30) {
                nodes {
                  ... on ProjectV2SingleSelectField {
                    id name options { id name }
                  }
                }
              }
            }
          }
        }
        """,
        {"pid": project_id},
    )
    for f in data["node"]["fields"]["nodes"]:
        if f and f.get("name") == name:
            return f["id"], {o["name"]: o["id"] for o in f.get("options") or []}

    created = gql(
        """
        mutation($pid: ID!, $name: String!, $opts: [ProjectV2SingleSelectFieldOptionInput!]!) {
          createProjectV2Field(input: {
            projectId: $pid,
            dataType: SINGLE_SELECT,
            name: $name,
            singleSelectOptions: $opts
          }) {
            projectV2Field {
              ... on ProjectV2SingleSelectField {
                id name options { id name }
              }
            }
          }
        }
        """,
        {"pid": project_id, "name": name, "opts": options},
    )
    fld = created["createProjectV2Field"]["projectV2Field"]
    return fld["id"], {o["name"]: o["id"] for o in fld.get("options") or []}


def set_single_select(project_id: str, item_id: str, field_id: str, option_id: str) -> None:
    gql(
        """
        mutation($pid: ID!, $iid: ID!, $fid: ID!, $oid: String!) {
          updateProjectV2ItemFieldValue(input: {
            projectId: $pid,
            itemId: $iid,
            fieldId: $fid,
            value: { singleSelectOptionId: $oid }
          }) { projectV2Item { id } }
        }
        """,
        {"pid": project_id, "iid": item_id, "fid": field_id, "oid": option_id},
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync OVPT Control Tower GitHub Project v2")
    parser.add_argument("--org", default=ORG)
    parser.add_argument("--title", default=PROJECT_TITLE)
    args = parser.parse_args(argv)

    proj = ensure_project(args.org, args.title)
    pid = proj["id"]
    print(f"Project: {proj['title']} (#{proj['number']}) -> {proj['url']}")

    prod_fid, prod_opts = ensure_single_select_field(pid, "Product", PRODUCT_OPTIONS)
    track_fid, track_opts = ensure_single_select_field(pid, "Track", TRACK_OPTIONS)

    synced = 0
    for repo in REPOS:
        # `/issues?state=open` returns both open issues AND open PRs with their GraphQL node_id
        items = rest_get(f"repos/{args.org}/{repo}/issues?state=open&per_page=50")
        if not isinstance(items, list):
            continue
        for it in items:
            node_id = it.get("node_id")
            if not node_id:
                continue
            title = str(it.get("title") or "")
            labels = [str(lb.get("name") or "") for lb in (it.get("labels") or []) if isinstance(lb, dict)]
            track = classify_track(repo, title, labels)
            added = gql(
                """
                mutation($pid: ID!, $cid: ID!) {
                  addProjectV2ItemById(input: {projectId: $pid, contentId: $cid}) {
                    item { id }
                  }
                }
                """,
                {"pid": pid, "cid": node_id},
            )
            item_id = added["addProjectV2ItemById"]["item"]["id"]
            if repo in prod_opts:
                set_single_select(pid, item_id, prod_fid, prod_opts[repo])
            if track in track_opts:
                set_single_select(pid, item_id, track_fid, track_opts[track])
            synced += 1

    print(f"Synced {synced} open issue(s)/PR(s) across {len(REPOS)} repos into {proj['url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
