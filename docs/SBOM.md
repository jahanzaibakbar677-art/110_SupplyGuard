# SBOM management

Queue a `sbom` scan of a folder (`.`), a `docker save` archive (`image.tar`) or an
allow-listed image reference. Each run stores a new version with both documents, the SHA-256
of the CycloneDX one, the component list with licences where Syft reports them, and the
number of dependency links.

    POST /api/projects/{id}/scans  {"kind":"sbom","target":".","artifact_id":3}

A registered file that is not a `.tar` archive is scanned as a single file.
`artifact_id` binds the SBOM to that artifact's digest. The digest is checked before and after
the scan. A gate run for an artifact requires a bound SBOM. CI can submit CycloneDX through `/ingest` (also accepts `artifact_id`); only the
CycloneDX document is stored then.

Download: `GET /api/sboms/{id}/download?format=cyclonedx|spdx`.
Re-check an old SBOM against today's data: `POST /api/sboms/{id}/correlate` (Grype).

Manifest-only projects give manifest-level accuracy: unpinned versions cannot be resolved.

The SBOM page and `GET /api/sboms/{id}/components` list each component with the matching
vulnerability findings (matched by package name and version).
