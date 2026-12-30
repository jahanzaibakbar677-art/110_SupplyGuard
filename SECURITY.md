# Security

## Controls

| Risk | Control |
|---|---|
| Command injection | one runner: tool allow-list, argument vectors, no shell, no user flags |
| Path traversal, symlink escape | relative paths only, resolved inside `workspace/<key>`; escaping links refused |
| Scanner hangs or floods | timeout that kills the process group; output and request size caps |
| Server secrets reaching tools | child processes get a scrubbed environment |
| Scanned code configuring the scanner | Checkov and Gitleaks read a copy with their config and ignore files removed; `gitleaks:allow` ignored; skipped Checkov checks force REVIEW_REQUIRED |
| Forged or stale evidence | CI and server findings kept apart; scans bound to digest and commit; optional maximum scan age |
| Spreadsheet formula injection | CSV export neutralises leading formula characters |
| Secret exposure | Gitleaks `--redact=100`; `Secret`/`Match` fields never read; text masked |
| Unauthorized image pulls | registry references must match an operator allow-list |
| Privilege | backend RBAC; CI tokens scoped to one project, stored hashed |
| Gate tampering by project owners | only security/admin change policy, owner, repository, signers, risk acceptance |
| Passwords and sessions | Argon2; short-lived JWT; role re-read on every request; login rate limit stored in the database |
| Accountability | audit events committed with the action |
| Dependency and pipeline attacks | pinned versions, scanner SHA-256 checks, actions pinned by commit |

## Trust boundaries and limitations

- **Scanning untrusted code is risky.** Scanners parse hostile input with the worker's
  privileges. Run the worker in the hardened container with no production access.
- **CI reports are trusted to the holder of the CI token.** A malicious job could submit a
  clean report. They are labelled `CI (reported)`. Signature and provenance are always
  verified by the server itself.
- **Commit binding depends on the caller.** A directory scan carries the commit the requester
  states; SupplyGuard does not clone repositories and cannot confirm it. Artifact and image
  scans are checked against the digest.
- Inline `checkov:skip` comments are still honoured, but they are counted and require review.
- Checkov and Gitleaks ignore rules cannot be configured per repository; accept a risk in
  SupplyGuard instead, with an expiry.
- No repository checkout with short-lived tokens: place files in the workspace or use CI.
- Registry-reference image scans have no configuration checks (root user and so on).
- The signing key is a file on the server. Use keyless signing for real releases; KMS keys are not supported.
- Login rate limiting is per username and client address; it does not stop distributed guessing.
- TLS is not terminated here; put a TLS proxy in front. The compose ports bind to localhost.
- Demonstration provenance is signed with the server key and is not independent evidence.
- Audit records are not tamper-evident.
- No scanner finds everything. An empty result is not proof of security.

## Reporting

Report vulnerabilities privately to the repository owner. Never include real secrets.
