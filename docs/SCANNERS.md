# Scanner integration guide

`bash ci/install-tools.sh <dir>` installs Trivy 0.77.0, Grype 0.124.0, Syft 1.58.0, Gitleaks
8.30.1, Cosign 3.1.7, OPA 1.23.3 (SHA-256 checked) and Checkov 3.4.20. Point
`SUPPLYGUARD_TOOLS_DIR` at the directory, or put it on `PATH`.

| Scan | Command shape | Clean result means |
|---|---|---|
| dependencies | `trivy fs --scanners vuln`, `grype dir:` | at least one engine ran; one missing engine gives REVIEW_REQUIRED |
| image | `trivy image --input`, `grype docker-archive:`, config inspection | as above |
| secrets | `gitleaks dir --redact=100 --ignore-gitleaks-allow` | no rule matched files in the folder (history is not scanned) |
| iac | `checkov -d --skip-download` | check the passed count: 0 passed and 0 failed means nothing applied |
| sbom | `syft scan` | see SBOM guide |

Vulnerability databases download from `mirror.gcr.io` (Trivy) and `grype.anchore.io` /
`toolbox-data.anchore.io` (Grype). If they cannot, the scan is `not_run`.
`SUPPLYGUARD_OFFLINE_SCANNERS=true` with pre-filled cache directories avoids downloads.

Scanner configuration inside scanned code (`.checkov.yaml`, `.gitleaks.toml`,
`.gitleaksignore`) is ignored, because it could run code or hide results. Checkov skip
comments are honoured but require review. If an image scan has no vulnerability database,
configuration findings are kept and the scan is still `not_run`.
`GET /api/projects/{id}/scanner-comparison` shows what each vulnerability engine reported.

Checkov's open-source build reports no severity, so policy limits the *number* of failures.

**Why no scanner actions:** in March 2026 the `trivy-action` tags were repointed to malware
([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
This project downloads releases and verifies pinned checksums instead. When upgrading, take
the new checksum from the release and check the project's advisories first.
