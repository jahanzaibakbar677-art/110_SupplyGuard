# Artifact signing and verification

## Server-side key signing (demonstration)

    cosign generate-key-pair           # keep cosign.key out of the repository
    export SUPPLYGUARD_COSIGN_KEY=/secure/cosign.key SUPPLYGUARD_COSIGN_PASSWORD=...

1. Put the file in the project workspace and register it (the digest is computed).
2. Add `cosign.pub` as a **trusted signer** for the project.
3. Sign, then Verify.

A signature alone means nothing: status is `verified` only when the file still has its
registered digest and Cosign accepts the bundle for a configured signer. Key-based bundles
are not logged in Rekor, so verification skips the transparency log.

## Keyless

Add a signer with the exact certificate identity and OIDC issuer, then attach a bundle:
`PUT /api/artifacts/{id}/signature`. Verification needs network access to Sigstore.
**Keyless has not been exercised.**

`scripts/local_pipeline.sh` signs and verifies with a throwaway key.
