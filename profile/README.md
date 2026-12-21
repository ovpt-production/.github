# OVPT Production

Open & Enterprise AI security, governance, and workspace platform suite.

## Public Open-Source Repositories

| Repository | Purpose |
| :--- | :--- |
| [`ai-guard`](https://github.com/ovpt-production/ai-guard) | AI security control plane, policy enforcement, and egress mediation |
| [`unleash`](https://github.com/ovpt-production/unleash) | Secure multi-provider AI workspace, router, and desktop/web runtime |

## Engineering & Security Standards

- **Supply Chain Integrity**: 100 % SHA-pinned GitHub Actions (`sha_pinning_required`), strict Action allowlist, SLSA provenance attestations, CycloneDX SBOMs, and fail-closed `0 Critical / 0 High fixable` CVE gates.
- **Aligned Releases**: Deterministic CalVer (`vYY.MM.DD.FIX`) enforced server-side with immutable signed release tags.
- **Secret Hygiene**: Organization-wide Secret Scanning, Push Protection, Validity Checks, and push rulesets blocking credential files.
- **Responsible Disclosure**: Report vulnerabilities privately via GitHub Security Advisories (see [`SECURITY.md`](https://github.com/ovpt-production/.github/blob/main/SECURITY.md)).
