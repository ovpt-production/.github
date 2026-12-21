# Security Policy — OVPT Production

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, use **GitHub Private Vulnerability Reporting** directly on the affected repository (`Security -> Advisories -> Report a vulnerability`).

Please include:
- Affected repository, commit SHA or CalVer tag (`vYY.MM.DD.FIX`)
- Clear reproduction steps or proof-of-concept
- Potential impact assessment

## Response Targets

- **Acknowledgement**: within 48 hours
- **Triage & severity assessment**: within 5 business days
- **Remediation**: Critical and High fixable issues are prioritized immediately through our automated `CVE-Watch` and release pipelines.

## Supply Chain Verification

All official release artifacts and container images publish `SHA256SUMS.txt`, CycloneDX SBOMs, and GitHub Attestations verifiable via:

```bash
sha256sum -c SHA256SUMS.txt
gh attestation verify SHA256SUMS.txt -R ovpt-production/<repository>
```
