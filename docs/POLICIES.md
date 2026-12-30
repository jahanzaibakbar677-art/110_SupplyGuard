# Policy guide

A policy is a mode plus parameters for `policies/gate.rego`. Versions are immutable.

| Rule | Default |
|---|---|
| `required_scans` | dependencies, secrets, iac, sbom (add `image` for containers) |
| `max_critical` / `max_high` | 0 / 5 |
| `max_secrets` / `max_iac_failures` | 0 / 0 |
| `disallowed_container_rules` | IMG_ROOT_USER, IMG_SECRET_ENV (also IMG_SSH_PORT, IMG_NO_HEALTHCHECK) |
| `require_sbom`, `require_signature`, `require_provenance` | true |
| `review_accepted_risk` | true |
| `trusted_builders` | empty |
| `max_scan_age_hours` | 0 (no age limit) |

| Decision | When | Blocks? |
|---|---|---|
| PASS | no violations, nothing to review | no |
| FAIL | enforced mode with a violation | yes |
| REVIEW_REQUIRED | advisory violation; partial scan; unknown severity; accepted risk; engine unavailable; skipped infrastructure checks | only if OPA itself failed in enforced mode |

A scan of another digest or commit, or one older than `max_scan_age_hours`, is a
`stale_scan` violation. Send the commit with the gate request to enforce it.

Example (`POST /api/policies`):

    {"name": "release", "mode": "enforced",
     "rules": {"required_scans": ["dependencies", "secrets", "iac", "sbom", "image"],
               "max_critical": 0, "max_high": 0, "max_scan_age_hours": 24,
               "trusted_builders": ["https://github.com/OWNER/SupplyGuard/.github/workflows/supplyguard.yml@SHA"]}}

Assign it with `PATCH /api/projects/{id}` `{"policy_id": 3}` (security or admin).

Deployment eligible means PASS **and** a specific artifact was evaluated.

Test changes with `opa test policies -v`. Because review results do not block, pipelines that
want a person to approve them should pass `--fail-on-review` to the CLI.

CLI:

    python -m app.cli gate --reports reports --policy ci/policies/release.json \
      --signature verified --provenance verified --commit "$GITHUB_SHA"

Exit codes: 0 allowed, 1 blocked, 2 review (with `--fail-on-review`).
