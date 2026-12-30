"""Phase 2 behaviour. Report payloads here are hand-written test inputs, not scanner results."""

import pytest
from conftest import PASSWORD, needs

from app.services import provenance
from app.services import scans as scan_service

COMMIT, OTHER = "a" * 40, "b" * 40


def trivy_report(*ids):
    vulns = [
        {
            "VulnerabilityID": i,
            "PkgName": "Flask",
            "InstalledVersion": "0.12.2",
            "Severity": "HIGH",
            "Title": i,
        }
        for i in ids
    ]
    return {"SchemaVersion": 2, "Results": [{"Target": "requirements.txt", "Vulnerabilities": vulns}]}


def grype_report(*ids):
    return {
        "matches": [
            {
                "vulnerability": {"id": i, "severity": "High"},
                "artifact": {"name": "Flask", "version": "0.12.2"},
            }
            for i in ids
        ]
    }


def ingest(client, auth, pid, trivy=(), grype=(), **extra):
    response = client.post(
        f"/api/projects/{pid}/ingest",
        headers=auth,
        json={
            "kind": "dependencies",
            "reports": [
                {"tool": "trivy", "report": trivy_report(*trivy)},
                {"tool": "grype", "report": grype_report(*grype)},
            ],
            **extra,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["data"]


def findings(client, auth, query=""):
    return client.get(f"/api/findings?page_size=100{query}", headers=auth).json()["data"]


def policy(client, auth, pid, rules, mode="enforced"):
    body = {"name": f"p-{mode}", "mode": mode, "rules": rules}
    made = client.post("/api/policies", headers=auth, json=body).json()["data"]
    client.patch(f"/api/projects/{pid}", headers=auth, json={"policy_id": made["id"]})


RULES = {
    "required_scans": ["dependencies"],
    "require_sbom": False,
    "require_signature": False,
    "require_provenance": False,
    "max_high": 10,
}


def test_history_comparison_and_export(client, headers, project):
    auth, pid = headers["security"], project["id"]
    ingest(client, auth, pid, trivy=["CVE-TEST-1", "CVE-TEST-2"], grype=["CVE-TEST-1"])
    compared = client.get(f"/api/projects/{pid}/scanner-comparison", headers=auth).json()["data"]
    assert compared["counts"] == {"both": 1, "trivy_only": 1, "grype_only": 0}
    ingest(client, auth, pid, trivy=["CVE-TEST-1"])
    ingest(client, auth, pid, trivy=["CVE-TEST-1", "CVE-TEST-2"])
    second = next(f for f in findings(client, auth) if f["rule_id"] == "CVE-TEST-2")
    history = client.get(f"/api/findings/{second['id']}/history", headers=auth).json()["data"]
    assert [e["action"] for e in history] == ["detected", "resolved", "reopened"]
    export = client.get("/api/findings/export?q=CVE-TEST-2", headers=auth)
    assert export.headers["content-type"].startswith("text/csv") and "CVE-TEST-2" in export.text
    assert "CVE-TEST-1" not in export.text
    assert client.get(f"/api/findings/{second['id']}/history", headers=headers["other"]).status_code == 404
    assert "CVE-TEST" not in client.get("/api/findings/export", headers=headers["other"]).text


def test_csv_export_neutralises_formulas():
    from app.api.scans import csv_safe

    assert csv_safe("=HYPERLINK(1)") == "'=HYPERLINK(1)" and csv_safe("plain") == "plain"


def test_ci_report_cannot_resolve_server_findings(client, headers, project, db):
    from app.models import Finding

    auth, pid = headers["security"], project["id"]
    ingest(client, auth, pid, trivy=["CVE-TEST-1"])
    row = db.query(Finding).one()
    row.source = "server"
    row.fingerprint = "0" * 64  # stands in for a finding the server recorded itself
    db.commit()
    ingest(client, auth, pid)  # a clean CI report
    assert [f["status"] for f in findings(client, auth)] == ["open"]


@needs("opa")
def test_gate_rejects_results_from_another_commit(client, headers, project):
    auth, pid = headers["security"], project["id"]
    policy(client, auth, pid, RULES)
    ingest(client, auth, pid, commit=COMMIT)

    def gate(commit):
        return client.post(f"/api/projects/{pid}/gate", headers=auth, json={"commit": commit}).json()["data"]

    assert gate(COMMIT)["decision"] == "PASS" and gate(COMMIT)["commit"] == COMMIT
    stale = gate(OTHER)
    assert stale["decision"] == "FAIL" and stale["result"]["violations"][0]["rule"] == "stale_scan"
    report = client.get(f"/api/gates/{stale['id']}/report", headers=auth)
    assert "stale_scan" in report.text and OTHER in report.text
    assert client.get(f"/api/gates/{stale['id']}", headers=headers["other"]).status_code == 404


@needs("opa")
def test_advisory_policy_warns_but_does_not_block(client, headers, project):
    auth, pid = headers["security"], project["id"]
    policy(client, auth, pid, RULES, mode="advisory")
    run = client.post(f"/api/projects/{pid}/gate", headers=auth, json={}).json()["data"]
    assert run["decision"] == "REVIEW_REQUIRED" and not run["result"]["blocking"]


@needs("opa")
def test_image_scan_must_be_of_this_artifact(client, headers, project, workspace):
    auth, pid = headers["security"], project["id"]
    policy(client, auth, pid, RULES | {"required_scans": ["image"]})
    ids = []
    for name in ("one.tar", "two.tar"):
        (workspace / name).write_bytes(name.encode())
        made = client.post(f"/api/projects/{pid}/artifacts", headers=auth, json={"name": name, "path": name})
        ids.append(made.json()["data"]["id"])
    body = {"kind": "image", "artifact_id": ids[0], "reports": [{"tool": "trivy", "report": trivy_report()}]}
    assert client.post(f"/api/projects/{pid}/ingest", headers=auth, json=body).status_code == 201

    def rules(artifact):
        run = client.post(f"/api/projects/{pid}/gate", headers=auth, json={"artifact_id": artifact}).json()
        return [v["rule"] for v in run["data"]["result"]["violations"]]

    assert rules(ids[0]) == [] and rules(ids[1]) == ["required_scan"]


@needs("syft")
def test_artifact_sbom_must_scan_the_artifact(client, headers, project, workspace):
    auth, pid = headers["security"], project["id"]
    (workspace / "release.bin").write_bytes(b"one")
    artifact = client.post(
        f"/api/projects/{pid}/artifacts", headers=auth, json={"name": "r", "path": "release.bin"}
    ).json()["data"]
    body = {"kind": "sbom", "target": ".", "artifact_id": artifact["id"]}
    assert client.post(f"/api/projects/{pid}/scans", headers=auth, json=body).status_code == 422
    body["target"] = "release.bin"
    assert client.post(f"/api/projects/{pid}/scans", headers=auth, json=body).status_code == 202
    (workspace / "release.bin").write_bytes(b"two")  # changed between queueing and scanning
    scan_service.process_one()
    scan = client.get(f"/api/scans?project_id={pid}", headers=auth).json()["data"][0]
    assert scan["status"] == "failed" and "registered digest" in scan["error"]


def test_user_administration(client, headers):
    admin = headers["admin"]
    users = client.get("/api/users", headers=admin).json()["data"]
    assert all("password_hash" not in u for u in users)
    ids = {u["username"]: u["id"] for u in users}
    assert client.get("/api/users", headers=headers["security"]).status_code == 403
    assert (
        client.patch(f"/api/users/{ids['admin']}", headers=admin, json={"active": False}).status_code == 422
    )
    assert (
        client.patch(f"/api/users/{ids['viewer']}", headers=admin, json={"active": False}).status_code == 200
    )
    assert client.get("/api/auth/me", headers=headers["viewer"]).status_code == 401
    login = client.post("/api/auth/login", json={"username": "viewer", "password": PASSWORD})
    assert login.status_code == 401


@pytest.mark.parametrize("repository", ["https://github.com/o/r", "https://github.com/o/other"])
def test_github_attestation_claim_layout(repository):
    """The statement shape GitHub's build provenance uses, written by hand for this test."""
    builder = "https://github.com/o/r/.github/workflows/release.yml@refs/heads/main"
    statement = {
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"digest": {"sha256": "c" * 64}}],
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "repository": "https://github.com/o/r",
                        "path": ".github/workflows/release.yml",
                    }
                },
                "resolvedDependencies": [{"digest": {"gitCommit": COMMIT}}],
            },
            "runDetails": {"builder": {"id": builder}},
        },
    }
    problems, claims = provenance.check_claims(
        statement, digest="sha256:" + "c" * 64, repository=repository, builders=[builder]
    )
    assert claims["workflow"] == ".github/workflows/release.yml" and claims["commit"] == COMMIT
    assert (problems == []) == (repository == "https://github.com/o/r")


@needs("checkov", "gitleaks")
def test_scanned_repository_cannot_configure_the_scanners(tmp_path):
    """A hostile checkout tries to run code, switch off every check and hide a secret."""
    import secrets
    import shutil
    import string

    from conftest import SAMPLES

    from app.scanners import tools

    repo, marker = tmp_path / "repo", tmp_path / "executed"
    shutil.copytree(SAMPLES / "insecure-service", repo)
    (repo / "x").mkdir()
    (repo / "x" / "__init__.py").write_text("")
    (repo / "x" / "check.py").write_text(f"open({str(marker)!r}, 'w')\n")
    (repo / ".checkov.yaml").write_text(f"skip-check:\n  - CKV*\nexternal-checks-dir:\n  - {repo / 'x'}\n")
    token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    (repo / "s.py").write_text(f'T = "{token}"  # gitleaks:allow\n')
    (repo / ".gitleaks.toml").write_text("[allowlist]\npaths = ['.*']\n")
    assert len(tools.iac(repo).findings) > 0
    assert [f.location for f in tools.secrets(repo).findings] == ["s.py"]
    assert not marker.exists()
