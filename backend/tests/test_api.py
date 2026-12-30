from datetime import UTC, datetime, timedelta

from conftest import PASSWORD, fixture, needs

from app.models import AuditEvent
from app.services import scans as scan_service


def ingest(client, auth, project_id, kind, reports):
    return client.post(
        f"/api/projects/{project_id}/ingest",
        headers=auth,
        json={"kind": kind, "reports": [{"tool": t, "report": r} for t, r in reports]},
    )


def dependency_reports():
    return [("trivy", fixture("trivy.json")), ("grype", fixture("grype.json"))]


def test_authentication_is_required_and_login_is_rate_limited(client, headers):
    assert client.get("/api/projects").status_code == 401
    assert client.get("/api/projects", headers={"Authorization": "Bearer nonsense"}).status_code == 401
    wrong = {"username": "admin", "password": "wrong-password"}
    codes = [client.post("/api/auth/login", json=wrong).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    assert client.post("/api/auth/login", json={**wrong, "password": PASSWORD}).status_code == 429


def test_validation_errors_do_not_echo_input(client, headers):
    response = client.post(
        "/api/projects",
        headers=headers["admin"],
        json={
            "key": "x1",
            "name": "n",
            "owner": "developer",
            "repository_url": "https://user:hunter2@github.com/a/b",
        },
    )
    assert response.status_code == 422 and "hunter2" not in response.text
    assert response.json()["error"]["details"][0]["field"] == "repository_url"


def test_registry_roles_and_visibility(client, headers, project):
    body = {"key": "two", "name": "Two", "repository_url": "https://github.com/a/b", "owner": "other"}
    for role in ("developer", "viewer"):
        assert client.post("/api/projects", headers=headers[role], json=body).status_code == 403
    assert client.post("/api/projects", headers=headers["admin"], json=body).status_code == 201
    listing = client.get("/api/projects?page_size=1", headers=headers["viewer"]).json()
    assert listing["meta"]["total"] == 2 and len(listing["data"]) == 1
    assert client.get("/api/projects", headers=headers["developer"]).json()["meta"]["total"] == 1
    url = f"/api/projects/{project['id']}"
    assert client.get(url, headers=headers["other"]).status_code == 404
    assert client.patch(url, headers=headers["developer"], json={"name": "New"}).status_code == 200
    assert client.patch(url, headers=headers["viewer"], json={"name": "x"}).status_code == 403
    for protected in ({"policy_id": 1}, {"repository_url": "https://github.com/evil/x"}):
        assert client.patch(url, headers=headers["developer"], json=protected).status_code == 403


def test_ci_token_is_scoped_to_its_project(client, headers, project):
    token = client.post(f"/api/projects/{project['id']}/ci-token", headers=headers["security"]).json()
    ci = {"Authorization": f"Bearer {token['data']['token']}"}
    assert ingest(client, ci, project["id"], "dependencies", dependency_reports()).status_code == 201
    assert ingest(client, ci, 999, "dependencies", dependency_reports()).status_code == 404
    for url in ("/api/projects", "/api/findings", "/api/policies"):
        assert client.get(url, headers=ci).status_code == 403
    assert client.post("/api/policies", headers=ci, json={}).status_code in (403, 422)


def test_finding_lifecycle_and_risk_acceptance(client, headers, project):
    pid, admin = project["id"], headers["security"]
    scan = ingest(client, admin, pid, "dependencies", dependency_reports()).json()["data"]
    assert scan["status"] == "succeeded" and scan["source"] == "ci" and scan["summary"]["new"] == 3
    critical = client.get("/api/findings?severity=CRITICAL", headers=admin).json()["data"][0]
    url = f"/api/findings/{critical['id']}"
    accept = {
        "status": "accepted",
        "note": "Not reachable in this service",
        "accepted_until": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
    }
    assert client.patch(url, headers=headers["developer"], json=accept).status_code == 403
    assert client.patch(url, headers=admin, json={**accept, "accepted_until": None}).status_code == 422
    assert client.patch(url, headers=admin, json=accept).json()["data"]["status"] == "accepted"
    # A partial report (one engine) must not resolve anything.
    empty = {"SchemaVersion": 2, "Results": []}
    partial = ingest(client, admin, pid, "dependencies", [("trivy", empty)]).json()["data"]
    assert partial["summary"]["resolved"] == 0
    full = ingest(client, admin, pid, "dependencies", [("trivy", empty), ("grype", {"matches": []})])
    assert full.json()["data"]["summary"]["resolved"] == 3
    again = ingest(client, admin, pid, "dependencies", dependency_reports()).json()["data"]
    assert again["summary"]["new"] == 0
    reopened = client.get("/api/findings?status=open", headers=admin).json()["meta"]["total"]
    assert reopened == 3


@needs("opa")
def test_gate_fails_with_reasons_and_passes_when_requirements_met(client, headers, project, db):
    pid, admin = project["id"], headers["security"]
    ingest(client, admin, pid, "dependencies", dependency_reports())
    result = client.post(f"/api/projects/{pid}/gate", headers=admin, json={}).json()["data"]
    assert result["decision"] == "FAIL" and not result["deployment_eligible"]
    rules = {v["rule"] for v in result["result"]["violations"]}
    assert {"critical_vulnerabilities", "required_scan", "sbom_required", "artifact_signature"} <= rules

    policy = client.post(
        "/api/policies",
        headers=admin,
        json={
            "name": "deps-only",
            "mode": "enforced",
            "rules": {
                "required_scans": ["dependencies"],
                "require_sbom": False,
                "require_signature": False,
                "require_provenance": False,
            },
        },
    ).json()["data"]
    client.patch(f"/api/projects/{pid}", headers=admin, json={"policy_id": policy["id"]})
    clean = [("trivy", {"SchemaVersion": 2}), ("grype", {"matches": []})]
    ingest(client, admin, pid, "dependencies", clean)
    result = client.post(f"/api/projects/{pid}/gate", headers=admin, json={}).json()["data"]
    assert result["decision"] == "PASS"
    # Passing without naming an artifact does not make anything deployable.
    assert not result["deployment_eligible"]
    assert client.get("/api/reports/overview", headers=admin).json()["data"]["decisions"]["PASS"] == 1
    assert db.query(AuditEvent).filter_by(action="gate.evaluate").count() == 2


def test_policy_versions_are_immutable(client, headers):
    body = {"name": "strict", "mode": "advisory", "rules": {}}
    versions = [
        client.post("/api/policies", headers=headers["security"], json=body).json()["data"]["version"]
        for _ in range(2)
    ]
    assert versions == [1, 2]
    bad = {**body, "rules": {"required_scans": ["magic"]}}
    assert client.post("/api/policies", headers=headers["security"], json=bad).status_code == 422
    assert client.post("/api/policies", headers=headers["developer"], json=body).status_code == 403


def test_queue_runs_and_missing_tool_is_not_run(client, headers, project, tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "tools_dir", tmp_path)  # no binaries here
    url = f"/api/projects/{project['id']}/scans"
    assert (
        client.post(url, headers=headers["developer"], json={"kind": "secrets", "target": "../x"}).status_code
        == 422
    )
    assert client.post(url, headers=headers["viewer"], json={"kind": "secrets"}).status_code == 403
    queued = client.post(url, headers=headers["developer"], json={"kind": "secrets"})
    assert queued.status_code == 202 and queued.json()["data"]["status"] == "queued"
    assert scan_service.process_one() and not scan_service.process_one()
    scan = client.get("/api/scans", headers=headers["developer"]).json()["data"][0]
    assert scan["status"] == "not_run" and "not installed" in scan["error"]


def test_timeouts_are_retried_then_fail(client, headers, project, monkeypatch):
    from app.scanners import runner

    def boom(*_):
        raise runner.ToolTimeout("gitleaks exceeded its time limit")

    monkeypatch.setattr(scan_service, "execute", boom)
    client.post(f"/api/projects/{project['id']}/scans", headers=headers["security"], json={"kind": "secrets"})
    while scan_service.process_one():
        pass
    scan = client.get("/api/scans", headers=headers["security"]).json()["data"][0]
    assert scan["status"] == "failed" and scan["attempts"] == 3


@needs("opa")
def test_clean_image_scan_does_not_clear_dependency_findings(client, headers, project):
    pid, auth = project["id"], headers["security"]
    clean = [("trivy", {"SchemaVersion": 2}), ("grype", {"matches": []})]
    ingest(client, auth, pid, "image", dependency_reports())
    ingest(client, auth, pid, "dependencies", dependency_reports())
    again = ingest(client, auth, pid, "image", clean).json()["data"]
    assert again["summary"]["resolved"] == 3
    result = client.post(f"/api/projects/{pid}/gate", headers=auth, json={}).json()["data"]
    assert result["input"]["counts"]["vulnerability"] == {"CRITICAL": 1, "LOW": 2}
