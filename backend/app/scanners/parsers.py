"""Pure report parsers: scanner JSON in, normalised findings out. No I/O."""

import json

from .findings import RawFinding, severity
from .masking import mask


class ReportError(ValueError):
    pass


def load(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportError("report is not valid JSON") from exc


def _fix(package: str, fixed: str | None) -> str:
    if fixed:
        return f"Upgrade {package} to {fixed}."
    return f"The scanner reports no fixed version of {package}."


def parse_trivy(data: dict) -> list[RawFinding]:
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ReportError("not a Trivy JSON report")
    found = []
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            found.append(
                RawFinding(
                    "vulnerability",
                    v["VulnerabilityID"],
                    (v.get("Title") or v["VulnerabilityID"])[:400],
                    severity(v.get("Severity")),
                    package=v.get("PkgName"),
                    installed_version=v.get("InstalledVersion"),
                    fixed_version=v.get("FixedVersion") or None,
                    location=result.get("Target"),
                    remediation=_fix(v.get("PkgName", "package"), v.get("FixedVersion")),
                    tools=["trivy"],
                )
            )
    return found


def parse_grype(data: dict) -> list[RawFinding]:
    if not isinstance(data, dict) or "matches" not in data:
        raise ReportError("not a Grype JSON report")
    found = []
    for match in data["matches"]:
        vuln, artifact = match["vulnerability"], match["artifact"]
        aliases = [r["id"] for r in match.get("relatedVulnerabilities") or []]
        # Prefer the CVE id so the same issue matches Trivy's identifier.
        rule = next((a for a in [vuln["id"], *aliases] if a.startswith("CVE-")), vuln["id"])
        fixed = ", ".join((vuln.get("fix") or {}).get("versions") or []) or None
        locations = artifact.get("locations") or [{}]
        found.append(
            RawFinding(
                "vulnerability",
                rule,
                (vuln.get("description") or rule)[:400],
                severity(vuln.get("severity")),
                package=artifact.get("name"),
                installed_version=artifact.get("version"),
                fixed_version=fixed,
                location=locations[0].get("path"),
                remediation=_fix(artifact.get("name", "package"), fixed),
                tools=["grype"],
                aliases=aliases,
            )
        )
    return found


def parse_gitleaks(data: list, strip_prefix: str = "") -> list[RawFinding]:
    if not isinstance(data, list):
        raise ReportError("not a Gitleaks JSON report")
    found = []
    for leak in data:
        # "Secret" and "Match" are intentionally never read.
        path = leak.get("File", "")
        if strip_prefix and path.startswith(strip_prefix):
            path = path[len(strip_prefix) :].lstrip("/")
        found.append(
            RawFinding(
                "secret",
                leak["RuleID"],
                mask(leak.get("Description") or leak["RuleID"])[:400],
                "HIGH",
                location=path,
                line=leak.get("StartLine"),
                remediation="Revoke and rotate the credential, then remove it from source and history.",
                tools=["gitleaks"],
            )
        )
    return found


def parse_checkov(data: dict | list) -> tuple[list[RawFinding], dict]:
    """Returns failed checks plus pass/fail totals. Open-source Checkov has no severities."""
    reports = data if isinstance(data, list) else [data]
    found, totals = [], {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0}
    for report in reports:
        if not isinstance(report, dict):
            raise ReportError("not a Checkov JSON report")
        summary = report.get("summary", report)  # an empty scan is a bare summary
        if "passed" not in summary:
            raise ReportError("not a Checkov JSON report")
        for key in totals:
            totals[key] += summary.get(key, 0)
        for check in (report.get("results") or {}).get("failed_checks") or []:
            lines = check.get("file_line_range") or [None]
            guide = check.get("guideline")
            found.append(
                RawFinding(
                    "iac",
                    check["check_id"],
                    check.get("check_name", check["check_id"])[:400],
                    severity(check.get("severity")),
                    package=check.get("resource"),
                    location=(check.get("file_path") or "").lstrip("/"),
                    line=lines[0],
                    remediation=f"See {guide}" if guide else "Change the resource so the check passes.",
                    tools=["checkov"],
                )
            )
    return found, totals


def parse_cyclonedx(data: dict) -> tuple[list[dict], int]:
    """Component inventory and number of dependency edges from a CycloneDX document."""
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise ReportError("not a CycloneDX document")
    components = []
    for c in data.get("components") or []:
        if c.get("type") == "file":
            continue
        licenses = []
        for entry in c.get("licenses") or []:
            lic = entry.get("license") or {}
            name = lic.get("id") or lic.get("name") or entry.get("expression")
            if name:
                licenses.append(name)
        components.append(
            {
                "name": c.get("name"),
                "version": c.get("version"),
                "type": c.get("type"),
                "purl": c.get("purl"),
                "licenses": licenses,
            }
        )
    edges = sum(len(d.get("dependsOn") or []) for d in data.get("dependencies") or [])
    return components, edges
