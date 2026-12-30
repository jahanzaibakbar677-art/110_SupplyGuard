# GitHub Actions integration

**These workflows pass `actionlint` but have never run on GitHub.**

0. Move `ci/github-workflows/*.yml` into `.github/workflows/` (see the README there).
1. Push SupplyGuard to a repository (public, or with reusable workflows shared).
2. Copy `ci/example-caller.yml` into the target repository's `.github/workflows/`.
3. Replace `OWNER/SupplyGuard` and `SHA`. `platform-ref` must equal the SHA in `uses:`;
   it is part of the signing identity that verification expects.
4. Protect the branch and require the gate job.

Pull requests use `ci/policies/pull-request.json` (no signing). Pushes with `release: true`
sign keylessly, attest, verify both and apply `release.json`. Set the `publish` input to push the image to GHCR after a passing gate (push events only; the
caller needs `packages: write`). The workflow checks its inputs first and fails on any
enforced violation; reports are kept either way.

Artifacts: scanner reports,
the release archive, signature bundle and `gate.json` / `gate.md` (also in the job summary).

The release artifact is the built image archive when there is a `Dockerfile`, otherwise a
source tarball. Deploy that exact file.

GitHub build attestations need a public repository or a GitHub Enterprise Cloud plan.
`docker build` runs repository code: do not add secrets to the scan job.
