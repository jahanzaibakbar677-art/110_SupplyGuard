# Provenance

| Origin | Made by | What it proves |
|---|---|---|
| `demonstration` | SupplyGuard's "Generate demo provenance" | only that the holder of the server key signed these claims |
| `external` | CI, attached with `PUT /api/artifacts/{id}/attestation` | what a trusted signer asserts about the build |
| GitHub attestation | `actions/attest-build-provenance` | checked in the workflow with `gh attestation verify` |

Server verification: Cosign must accept the DSSE bundle for a trusted signer, then the
statement's subject digest, predicate type (SLSA v1), source repository, builder id (in the
policy's `trusted_builders`) and commit are checked. Unsigned metadata stays `unverified`.

The demo builder id is `https://supplyguard.local/builders/demo`. **Never trust it in a
production policy.** The format is SLSA v1 compatible; no SLSA level is claimed.

The CI CLI receives `--provenance verified` from the workflow after `gh attestation verify`
succeeds, so `trusted_builders` applies to server-side gates only.

Both the SupplyGuard demo layout and GitHub's `workflow: {repository, path, ref}` layout are
read. The GitHub layout is covered by a test with a constructed statement, not a real
GitHub attestation.
