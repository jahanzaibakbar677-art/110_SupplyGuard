import pytest
from conftest import fixture

from app.scanners import parsers
from app.scanners.findings import merge
from app.scanners.masking import mask


def test_trivy_and_grype_reports_merge_into_one_issue():
    merged = merge(parsers.parse_trivy(fixture("trivy.json")) + parsers.parse_grype(fixture("grype.json")))
    by_id = {f.rule_id: f for f in merged}
    assert set(by_id) == {"CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"}
    shared = by_id["CVE-0000-0001"]
    assert shared.tools == ["grype", "trivy"] and shared.severity == "CRITICAL"
    assert shared.remediation == "Upgrade demo-lib to 1.0.1."
    assert by_id["CVE-0000-0003"].severity == "LOW"
    assert "no fixed version" in by_id["CVE-0000-0002"].remediation


def test_gitleaks_secret_and_match_are_never_read():
    value = "s3cr3t-" + "value-000"
    found = parsers.parse_gitleaks(
        [{"RuleID": "generic", "File": "/w/a.py", "StartLine": 3, "Secret": value, "Match": f"key={value}"}],
        "/w",
    )
    assert found[0].location == "a.py" and found[0].line == 3
    assert value not in repr(found)


def test_masking_patterns():
    samples = [
        "AKIA" + "A" * 16,
        "ghp_" + "b" * 36,
        "https://user:hunter2@example.test/x",
        "password=hunter2",
    ]
    for text in samples:
        assert "[REDACTED]" in mask(text)
    assert mask("nothing sensitive") == "nothing sensitive"


def test_checkov_totals_and_locations():
    findings, totals = parsers.parse_checkov(
        {
            "summary": {"passed": 1, "failed": 1, "skipped": 0, "parsing_errors": 0},
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_X",
                        "check_name": "n",
                        "file_path": "/main.tf",
                        "file_line_range": [2, 9],
                        "resource": "aws_x.y",
                    }
                ]
            },
        }
    )
    assert totals["passed"] == 1 and (findings[0].location, findings[0].line) == ("main.tf", 2)


def test_cyclonedx_components_licenses_and_edges():
    components, edges = parsers.parse_cyclonedx(
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "a", "version": "1", "type": "library", "licenses": [{"license": {"id": "MIT"}}]},
                {"name": "/etc/x", "type": "file"},
            ],
            "dependencies": [{"ref": "a", "dependsOn": ["b", "c"]}],
        }
    )
    assert components == [{"name": "a", "version": "1", "type": "library", "purl": None, "licenses": ["MIT"]}]
    assert edges == 2


@pytest.mark.parametrize(
    "parser", [parsers.parse_trivy, parsers.parse_grype, parsers.parse_cyclonedx, parsers.parse_checkov]
)
def test_wrong_report_is_rejected_not_treated_as_clean(parser):
    with pytest.raises(parsers.ReportError):
        parser({"unexpected": True})
