# Architecture

## 1. Overall

```mermaid
flowchart LR
  UI[React dashboard] -->|JWT| API[FastAPI]
  CI[GitHub Actions] -->|CI token: reports, bundles, gate| API
  API --> DB[(PostgreSQL)]
  DB -->|SKIP LOCKED queue| W[Scan worker]
  W --> R[Safe tool runner]
  API --> R
  R --> T[Trivy, Grype, Gitleaks, Checkov, Syft, Cosign, OPA]
  W --> WS[[Workspace: one folder per project]]
```

`backend/app`: `api/` (HTTP, authorization), `services/` (queue, gate, provenance, paths,
audit), `scanners/` (runner, adapters, pure parsers, masking), `models.py`, `cli.py`.
The worker runs inside the API process by default; Compose runs it as its own service
(`python -m app.cli worker`).

SupplyGuard does not clone repositories or hold repository credentials. An operator or CI
job places a checkout in `workspace/<project key>`, or CI scans itself and submits reports.

## 2. Scanning workflow

```mermaid
sequenceDiagram
  participant U as User
  participant A as API
  participant D as PostgreSQL
  participant W as Worker
  participant S as Scanner
  U->>A: POST /projects/{id}/scans
  A->>A: authorize, validate target
  A->>D: scan (queued)
  W->>D: claim with FOR UPDATE SKIP LOCKED
  W->>S: fixed argv, timeout, clean env, repo's scanner config removed
  alt tool or database unavailable
    W->>D: not_run
  else timeout
    W->>D: requeue, then failed after 3 attempts
  else report
    W->>D: upsert findings, resolve unseen ones only if every engine ran
  end
```

## 3. SBOM and vulnerability correlation

```mermaid
flowchart LR
  Src[Directory or image] --> Syft
  Syft --> CDX[CycloneDX]
  Syft --> SPDX
  CDX --> Store[(Versioned SBOM, sha256, components)]
  SPDX --> Store
  Store --> DL[Download]
  Store -->|sbom:| Grype --> Findings[(Findings)]
```

## 4. Signing and verification

```mermaid
flowchart LR
  File[Artifact] --> Dig[SHA-256 registered]
  File --> Sign[cosign sign-blob] --> B[Bundle]
  B --> V{Digest unchanged AND\nbundle verifies against a\ntrusted signer}
  Dig --> V
  Trust[(Trusted signers per project)] --> V
  V -->|yes| OK[verified]
  V -->|no| NO[failed]
```

## 5. Provenance

```mermaid
flowchart TD
  P[Provenance] --> S{Signed attestation?}
  S -->|no| U[unverified]
  S -->|yes| C{Cosign verifies with a trusted signer?}
  C -->|no| F[failed]
  C -->|yes| M{subject digest, repository,\ntrusted builder, commit match?}
  M -->|no| F
  M -->|yes| V[verified]
```

## 6. Policy evaluation and gate

```mermaid
flowchart LR
  Scans --> In[Gate input]
  Findings --> In
  SBOM --> In
  Sig[Signature and provenance\nverified now] --> In
  Pol[Policy version] --> In
  In --> OPA[policies/gate.rego]
  OPA --> Pass[PASS]
  OPA --> Rev[REVIEW_REQUIRED]
  OPA --> Fail[FAIL]
```

## Decisions

- **One Rego file** serves both the server and the CI CLI, so they cannot disagree.
- **Policies are parameters, not user-supplied Rego.** Rego can call the network; accepting it
  from users would add an injection surface.
- **The database is the queue.** No broker to run; `SKIP LOCKED` allows several workers.
- **Findings are recorded per source, scan kind and target**, and counted once per issue at the
  gate. A CI report can never resolve a finding the server detected.
- **Scans are bound to what they read.** Artifact and image scans record the digest; the gate
  rejects a scan of a different digest, a different commit, or one older than the policy allows.
- **Verification is repeated at gate time**; history is never reused as proof.
