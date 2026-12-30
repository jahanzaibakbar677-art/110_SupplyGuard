# API reference

Generated from the application's OpenAPI schema. Interactive docs: `/docs`; schema: `/openapi.json`.

All `/api` routes except login need `Authorization: Bearer <token>`. Success: `{"data": …, "meta": {page, page_size, total}}`
(`meta` on lists). Failure: `{"error": {"code", "message", "details"?}}`. Lists accept `page` and `page_size` (max 100).

Roles: **admin**, **security** (manage projects, policies, signers, signing, risk acceptance), **developer** (own projects:
edit, scan, register and verify artifacts, run the gate), **viewer** (read all), **CI token** (one project: ingest, gate, attach bundles).

| Method | Path | Query / body |
|---|---|---|
| GET | `/health` |  |
| POST | `/api/auth/login` | body `Login`: username, password |
| GET | `/api/auth/me` |  |
| POST | `/api/users` | body `UserIn`: username, password, role |
| GET | `/api/users` | page; page_size |
| PATCH | `/api/users/{user_id}` | body `UserPatch`: role, active |
| GET | `/api/audit` | page; page_size |
| GET | `/api/projects` | q; environment; page; page_size |
| POST | `/api/projects` | body `ProjectIn`: key, name, repository_url, provider, default_branch, technologies, owner, environment, policy_id |
| GET | `/api/projects/{project_id}` |  |
| PATCH | `/api/projects/{project_id}` | body `ProjectPatch`: name, repository_url, default_branch, technologies, owner, environment, policy_id |
| POST | `/api/projects/{project_id}/ci-token` |  |
| POST | `/api/projects/{project_id}/scans` | body `ScanIn`: kind, target, commit, artifact_id |
| POST | `/api/projects/{project_id}/ingest` | body `IngestIn`: kind, reports, commit, target, artifact_id |
| GET | `/api/scans` | project_id; kind; status; page; page_size |
| GET | `/api/findings` | project_id; category; severity; status; q; page; page_size |
| GET | `/api/findings/export` | project_id; category; severity; status; q |
| GET | `/api/findings/{finding_id}/history` |  |
| GET | `/api/projects/{project_id}/scanner-comparison` |  |
| PATCH | `/api/findings/{finding_id}` | body `FindingPatch`: status, note, accepted_until |
| GET | `/api/projects/{project_id}/sboms` | page; page_size |
| GET | `/api/sboms/{sbom_id}/components` | q; page; page_size |
| GET | `/api/sboms/{sbom_id}/download` | format |
| POST | `/api/sboms/{sbom_id}/correlate` |  |
| GET | `/api/policies` | page; page_size |
| POST | `/api/policies` | body `PolicyIn`: name, description, mode, rules |
| GET | `/api/projects/{project_id}/artifacts` | page; page_size |
| POST | `/api/projects/{project_id}/artifacts` | body `ArtifactIn`: name, path, commit |
| POST | `/api/artifacts/{artifact_id}/sign` |  |
| PUT | `/api/artifacts/{artifact_id}/signature` | body `BundleIn`: bundle |
| POST | `/api/artifacts/{artifact_id}/provenance` | body `ProvenanceIn`: commit, workflow, sign |
| PUT | `/api/artifacts/{artifact_id}/attestation` | body `BundleIn`: bundle |
| POST | `/api/artifacts/{artifact_id}/verify` |  |
| GET | `/api/projects/{project_id}/signers` |  |
| POST | `/api/projects/{project_id}/signers` | body `SignerIn`: name, kind, public_key, identity, issuer |
| DELETE | `/api/signers/{signer_id}` |  |
| POST | `/api/projects/{project_id}/gate` | body `GateIn`: artifact_id, commit |
| GET | `/api/gates` | project_id; decision; page; page_size |
| GET | `/api/gates/{gate_id}` |  |
| GET | `/api/gates/{gate_id}/report` |  |
| GET | `/api/reports/overview` |  |
