# OVPT — Sovereign AI Security, Governance & Workspace Suite

**Built in France** · Sovereign-by-design, local-first, and auditable AI tooling for engineering teams and regulated organizations.

🌐 **Website**: [ovpt.ai](https://ovpt.ai) · 📬 **Contact**: `contact@ovpt.ai` · 🛡️ **Security**: [`SECURITY.md`](https://github.com/ovpt-production/.github/blob/main/SECURITY.md)

---

## Open-Source Projects

| Project | Purpose | Documentation | Community | License |
| :--- | :--- | :---: | :---: | :---: |
| **[`ai-guard`](https://github.com/ovpt-production/ai-guard)** | Local-first AI agent control plane — policy authorization, egress filtering, cryptographic hash-chained per-tenant audit & unified dashboard (**Rust + React**) | [Docs & Quickstart](https://ovpt-production.github.io/ai-guard/) | [Discussions](https://github.com/ovpt-production/ai-guard/discussions) | Apache-2.0 |
| **[`unleash`](https://github.com/ovpt-production/unleash)** | Local-first AI agent & durable workflow orchestrator — per-user Rust daemon, SQLite ledger, multi-provider gateway, CLI/TUI/GUI/Web parity & AI-Guard integration | [Docs & Quickstart](https://ovpt-production.github.io/unleash/) | [Discussions](https://github.com/ovpt-production/unleash/discussions) | Apache-2.0 |

> **Enterprise Suite**: alongside our open-source foundations, OVPT develops a private sovereign Enterprise suite covering AI workflow orchestration, regulated document & asset management, transcription, and operations observability.

---

## Engineering & Security Posture

- **Static Analysis & Reachability**: GitHub CodeQL (`security-extended` query suite) + Dependabot Reachability enforced across all repositories with merge gates.
- **Supply Chain Integrity**: 100 % SHA-pinned GitHub Actions (`sha_pinning_required`), strict Action allowlist, SLSA provenance attestations, CycloneDX / SPDX 2.3 SBOMs, and fail-closed `0 Critical / 0 High fixable` CVE gates.
- **Deterministic Aligned Releases**: Canonical UTC CalVer (`vYY.MM.DD.FIX`) enforced server-side with immutable release tags (`ovpt-immutable-release-tags`).
- **Defense-in-Depth Secret Hygiene**: Public Secret Scanning + Push Protection on open-source repositories, server-side push rulesets blocking credential files & oversized artifacts, and mandatory local/CI `gitleaks` guards.
- **Coordinated Vulnerability Disclosure (CNA)**: Private Vulnerability Reporting is enabled on all public repositories (`ai-guard`, `unleash`). Please report security issues privately via GitHub Security Advisories or see [`SECURITY.md`](https://github.com/ovpt-production/.github/blob/main/SECURITY.md).
