import json
import re

import yaml
from conftest import BACKEND, fixture, needs

from app import cli

ROOT = BACKEND.parent


def test_unreadable_or_missing_reports_count_as_not_run(tmp_path):
    (tmp_path / "dependencies-trivy.json").write_text(json.dumps(fixture("trivy.json")))
    (tmp_path / "secrets-gitleaks.json").write_text("truncated{")
    scans, findings, sbom = cli.load_reports(tmp_path)
    assert scans == {"dependencies": {"status": "succeeded", "engines_failed": ["grype"]}}
    assert len(findings) == 2 and not sbom


@needs("opa")
def test_cli_exit_code_enforces_the_policy(tmp_path):
    args = ["gate", "--reports", str(tmp_path), "--output", str(tmp_path / "out")]
    assert cli.main([*args, "--policy", str(ROOT / "ci/policies/release.json")]) == 1
    advisory = tmp_path / "advisory.json"
    advisory.write_text(json.dumps({"mode": "advisory", "rules": {}}))
    assert cli.main([*args, "--policy", str(advisory)]) == 0
    assert cli.main([*args, "--policy", str(advisory), "--fail-on-review"]) == 2
    assert "REVIEW_REQUIRED" in (tmp_path / "out/gate.md").read_text()


def test_workflows_parse_and_pin_every_action():
    files = list((ROOT / ".github/workflows").glob("*.yml")) or list(
        (ROOT / "ci/github-workflows").glob("*.yml")
    )
    assert files
    for path in files:
        assert yaml.safe_load(path.read_text())["jobs"]
        for reference in re.findall(r"uses:\s*(\S+)", path.read_text()):
            assert re.search(r"@[0-9a-f]{40}$", reference), f"{path.name}: {reference} is not pinned"
