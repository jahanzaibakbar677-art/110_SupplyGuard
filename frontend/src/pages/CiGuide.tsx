const EXAMPLE = `jobs:
  supplyguard:
    uses: OWNER/SupplyGuard/.github/workflows/supplyguard.yml@SHA
    permissions: { contents: read, id-token: write, attestations: write }
    with:
      platform-repository: OWNER/SupplyGuard
      platform-ref: SHA
      release: \${{ github.event_name == 'push' }}`

export function CiGuide() {
  return (
    <section>
      <h1>CI/CD integration</h1>
      <p>Add the reusable workflow to a repository. Pin it to a full commit SHA.</p>
      <pre tabIndex={0}>{EXAMPLE}</pre>
      <ol>
        <li>Scan dependencies, secrets and infrastructure, then the container image if there is a Dockerfile.</li>
        <li>Generate CycloneDX and SPDX SBOMs.</li>
        <li>On release runs, sign keylessly and create a GitHub build attestation.</li>
        <li>Verify both, evaluate the policy, and fail the job if an enforced rule fails.</li>
      </ol>
      <p>
        To record CI results here, create a CI token on the project page and POST each scanner report to
        <code> /api/projects/&lt;id&gt;/ingest</code>. Reported results are labelled “CI (reported)”.
      </p>
    </section>
  )
}
