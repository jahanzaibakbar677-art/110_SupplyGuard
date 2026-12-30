# SupplyGuard handoff (2026-12-29)

## Portfolio identity

| Field | Value |
|---|---|
| Project ID (global) | **110** |
| Category Project No. | **Cloud & DevOps 09** |
| Folder | `Cloud_DevOps_projects/110_SupplyGuard` |
| ZIP backup | `Cloud_DevOps_projects/110_SupplyGuard.zip` |

## Action needed

Move the two workflows from `ci/github-workflows/` into `.github/workflows/` (commands in
that folder's README). The delivery tool cannot write `.github`.

## Verification

Linux cloud sandbox: Python 3.13, PostgreSQL 16, Node 22, Docker 29. Trivy 0.77.0,
Grype 0.124.0, Syft 1.58.0, Gitleaks 8.30.1, Checkov 3.4.20, Cosign 3.1.7, OPA 1.23.3.

| Check | Result |
|---|---|
| pytest (PostgreSQL; real Gitleaks, Checkov, Syft, Cosign, OPA) | PASS, 53/53, 88% line coverage |
| `opa check --strict`, `opa test` | PASS, 18/18 |
| Ruff; Alembic upgrade, downgrade, drift | PASS |
| Frontend tests, type check, production build | PASS, 7/7 |
| Live API + separate worker + UI in headless Chrome, 1280 and 390 px | PASS, no console errors, no page overflow |
| `scripts/e2e_demo.py` (live API and worker, two images built by Docker) | PASS, results below |
| `scripts/local_pipeline.sh insecure-service` | PASS as a test: gate correctly FAILs (exit 1) |
| pip-audit, npm audit | PASS, no known vulnerabilities |
| actionlint, shellcheck, `docker compose config` | PASS |
| Gitleaks and Checkov on SupplyGuard's own code and workflows | PASS |
| zizmor | one expected finding: the placeholder ref in `ci/example-caller.yml` |

### Scanners

| Tool | Status |
|---|---|
| Gitleaks, Checkov, Syft | **verified**: real runs on the samples |
| Cosign, OPA | **verified**: real signing, verification and policy evaluation |
| Trivy, Grype | **NOT RUN** for vulnerability matching: database hosts blocked. Parsers tested with fictional fixtures; missing database reported as `not_run` |

### End-to-end demonstration

| Step | Insecure sample | Hardened sample |
|---|---|---|
| Secrets | 1 finding; value absent from the API | 0 |
| Infrastructure | 29 failed, 78 passed | 0 failed, 5 passed |
| Image | 4 configuration findings; vulnerabilities NOT RUN | 0 configuration findings; vulnerabilities NOT RUN |
| SBOM (CycloneDX 1.7, SPDX 2.3, bound to digest) | 3 components | 0 components (`FROM scratch`) |
| Signature before / after trusting the signer | failed / verified | failed / verified |
| Provenance (local demonstration) | missing / verified | missing / verified |
| Release policy | FAIL | FAIL (required dependency scan did not run) |
| Offline policy (no dependency requirement) | FAIL | **PASS**, eligible |
| Wrong commit | FAIL | FAIL |
| Advisory policy | REVIEW_REQUIRED | REVIEW_REQUIRED |
| Tampered artifact | FAIL | FAIL |

The offline PASS says nothing about vulnerabilities: that policy does not require the scan
that could not run. It exists to show a passing gate honestly in a blocked network.

## NOT RUN

| Item | Why |
|---|---|
| Trivy and Grype vulnerability matching and SBOM correlation | database hosts blocked |
| SupplyGuard Docker image builds, `docker compose up` | image registry blocked |
| Registry image scan | no registry access |
| GitHub Actions on GitHub, GHCR publication | needs a push to GitHub |
| Keyless signing, GitHub attestations | need GitHub's OIDC identity |

To verify matching: allow `mirror.gcr.io`, `grype.anchore.io`, `toolbox-data.anchore.io`,
then run `pytest` and `scripts/e2e_demo.py`.

## Fixed during final security review

- A scanned repository's `.checkov.yaml` could run its own Python inside the scan worker and
  disable every check; `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments could
  hide secrets. Scanner configuration from scanned code is now ignored.
- A CI token could resolve findings the server had detected itself.
- Genuine GitHub attestations would have failed the provenance check.

## Known limitations

See `SECURITY.md`.
