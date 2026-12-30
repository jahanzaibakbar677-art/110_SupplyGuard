# SupplyGuard: Enterprise DevSecOps and Software Supply Chain Security Platform

Register projects, scan their code, dependencies, images and infrastructure, keep SBOMs,
sign and verify artifacts, and block releases that break policy.

**Status: feature complete, partly verified.** Secret, infrastructure, SBOM, signing,
provenance, policy and gate paths ran end to end with the real tools. **Vulnerability
matching has never run against a real database** (Trivy and Grype could not download one),
SupplyGuard's own container images were not built, and the GitHub Actions workflows have
not run on GitHub. `HANDOFF.md` lists every check.

![Security gate result](docs/images/gate.png)

The screenshot is from a local run over the intentionally insecure sample project: the gate
fails, and it reports the dependency scan as not run rather than clean.

## What it does

| Area | Tool | Notes |
|---|---|---|
| Dependency vulnerabilities | Trivy + Grype | merged and deduplicated |
| Secrets | Gitleaks | values are never stored |
| Infrastructure as Code | Checkov | Terraform, Kubernetes, Dockerfile, CloudFormation, Actions |
| Container images | Trivy + Grype + config checks | `.tar` archives or allow-listed registries |
| SBOM | Syft | CycloneDX and SPDX, versioned |
| Signing and provenance | Cosign | verified against trusted signers, SLSA v1 predicate |
| Policy and gate | OPA | PASS, FAIL or REVIEW_REQUIRED with reasons |
| CI | GitHub Actions | reusable workflow and offline gate CLI |
| History and reporting | | finding history, scanner comparison, CSV export, gate reports, audit log |

The rule throughout: **a check that did not run is never a pass.**

## How it differs from other portfolio projects

| Project | Centre of gravity | SupplyGuard instead |
|---|---|---|
| 108 PlatformForge | creating, provisioning and deploying applications | decides whether software is safe to ship; provisions nothing |
| 109 ResilienceLab | reliability of running services | security of the build and delivery chain before runtime |
| 58 DependencyGuard | one CLI matching dependency files to advisories | a multi-user platform: many scanners, SBOMs, signing, provenance, policy, CI |
| 25 PipelinePro, 28 DeployFlow | a CI or container demo | a pipeline that enforces security policy on other repositories |

## Quick start

    cp .env.example .env        # fill in both secrets
    docker compose up --build -d
    docker compose exec api python -m app.cli create-user admin

Open http://localhost:8080. Running without Docker, the demo data and troubleshooting are in
[docs/SETUP.md](docs/SETUP.md). The one-command demonstration is
`bash scripts/local_pipeline.sh insecure-service` (needs the scanners on `PATH`).
`python scripts/e2e_demo.py` drives the whole flow through the API, including passing and
failing gates (needs an empty database, the scanners and Docker).

## Documentation

[Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Handoff](HANDOFF.md) ·
[API](docs/API.md) · [Scanners](docs/SCANNERS.md) · [SBOM](docs/SBOM.md) ·
[Signing](docs/SIGNING.md) · [Provenance](docs/PROVENANCE.md) · [Policies](docs/POLICIES.md) ·
[GitHub Actions](docs/GITHUB_ACTIONS.md) · [Setup](docs/SETUP.md)
