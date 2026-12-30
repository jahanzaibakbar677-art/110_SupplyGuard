"""These run the real binaries. Nothing here is mocked."""

import hashlib
import io
import json
import secrets
import shutil
import string
import subprocess
import tarfile

import pytest
from conftest import SAMPLES, needs

from app.config import get_settings
from app.scanners import runner, tools
from app.services import gate
from app.services import scans as scan_service


def run_scan(client, auth, project_id, kind, target=".", **extra):
    response = client.post(
        f"/api/projects/{project_id}/scans", headers=auth, json={"kind": kind, "target": target, **extra}
    )
    assert response.status_code == 202, response.text
    scan_service.process_one()
    return client.get(f"/api/scans?project_id={project_id}", headers=auth).json()["data"][0]


def docker_archive(path, user="root", env=("API_TOKEN=dummy",)):
    """A minimal docker-save layout, so image inspection needs no daemon or registry."""
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tar:
        content = b'ID=alpine\nVERSION_ID="3.20.0"\nNAME="Alpine Linux"\n'
        info = tarfile.TarInfo("etc/os-release")
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    diff = hashlib.sha256(layer.getvalue()).hexdigest()
    config = json.dumps(
        {
            "os": "linux",
            "architecture": "amd64",
            "config": {"User": user, "Env": list(env), "ExposedPorts": {"22/tcp": {}}},
            "rootfs": {"type": "layers", "diff_ids": [f"sha256:{diff}"]},
        }
    ).encode()
    name = hashlib.sha256(config).hexdigest() + ".json"
    manifest = json.dumps([{"Config": name, "RepoTags": ["demo:test"], "Layers": ["layer.tar"]}]).encode()
    with tarfile.open(path, "w") as tar:
        for entry, data in ((name, config), ("layer.tar", layer.getvalue()), ("manifest.json", manifest)):
            info = tarfile.TarInfo(entry)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


@needs("gitleaks")
def test_real_secret_scan_masks_the_value(client, headers, project, workspace, db):
    token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    (workspace / "settings.py").write_text(f'GITHUB_TOKEN = "{token}"\n')
    auth = headers["developer"]
    scan = run_scan(client, auth, project["id"], "secrets")
    assert scan["status"] == "succeeded" and scan["summary"]["findings"] >= 1, scan
    response = client.get("/api/findings?category=secret", headers=auth)
    assert response.json()["data"][0]["location"] == "settings.py"
    assert token not in response.text and token not in json.dumps(scan)


@needs("checkov")
def test_real_iac_scan(client, headers, project, workspace):
    shutil.copytree(SAMPLES / "insecure-service", workspace, dirs_exist_ok=True)
    scan = run_scan(client, headers["security"], project["id"], "iac")
    assert scan["status"] == "succeeded", scan
    found = client.get("/api/findings?category=iac&page_size=100", headers=headers["security"]).json()["data"]
    assert {"Dockerfile", "k8s/deployment.yaml", "terraform/main.tf"} <= {f["location"] for f in found}
    assert all(f["line"] for f in found)


@needs("syft")
def test_real_sbom_generation_download_and_versions(client, headers, project, workspace):
    shutil.copytree(SAMPLES / "insecure-service", workspace, dirs_exist_ok=True)
    auth = headers["security"]
    for _ in range(2):
        assert run_scan(client, auth, project["id"], "sbom")["status"] == "succeeded"
    sboms = client.get(f"/api/projects/{project['id']}/sboms", headers=auth).json()["data"]
    assert [s["version"] for s in sboms] == [2, 1] and sboms[0]["formats"] == ["cyclonedx", "spdx"]
    components = client.get(f"/api/sboms/{sboms[0]['id']}/components?q=flask", headers=auth).json()["data"]
    assert components[0]["version"] == "0.12.2"
    spdx = client.get(f"/api/sboms/{sboms[0]['id']}/download?format=spdx", headers=auth)
    assert spdx.json()["spdxVersion"].startswith("SPDX-")


def test_image_configuration_checks(tmp_path):
    from app.scanners import image

    docker_archive(tmp_path / "bad.tar")
    meta = image.inspect(tmp_path / "bad.tar")
    assert meta["env_names"] == ["API_TOKEN"] and "dummy" not in json.dumps(meta)
    rules = {f.rule_id for f in image.config_findings(meta, "bad.tar")}
    assert rules == {"IMG_ROOT_USER", "IMG_SECRET_ENV", "IMG_SSH_PORT", "IMG_NO_HEALTHCHECK"}


@needs("cosign", "syft", "opa")
def test_real_signing_provenance_and_gate(client, headers, project, workspace, tmp_path):
    subprocess.run(
        [
            runner.locate("cosign"),
            "generate-key-pair",
            "--output-key-prefix",
            str(get_settings().cosign_key.with_suffix("")),
        ],
        check=True,
        capture_output=True,
        env={"COSIGN_PASSWORD": "test-password"},
    )  # noqa: S603
    public = get_settings().cosign_key.with_suffix(".pub").read_text()
    auth, pid = headers["security"], project["id"]
    release = workspace / "release.bin"
    release.write_bytes(b"release contents")
    artifact = client.post(
        f"/api/projects/{pid}/artifacts", headers=auth, json={"name": "release", "path": "release.bin"}
    ).json()["data"]
    base = f"/api/artifacts/{artifact['id']}"
    signed = client.post(f"{base}/sign", headers=auth)
    assert signed.status_code == 200, signed.text
    assert client.post(f"{base}/sign", headers=headers["developer"]).status_code == 403

    def statuses():
        history = client.post(f"{base}/verify", headers=auth).json()["data"]["verifications"]
        return {v["kind"]: v["status"] for v in reversed(history)}

    # A signature exists but no signer is trusted: that is not trust.
    assert statuses() == {"signature": "failed", "provenance": "missing"}
    client.post(
        f"/api/projects/{pid}/signers",
        headers=auth,
        json={"name": "release-key", "kind": "key", "public_key": public},
    )
    assert statuses()["signature"] == "verified"

    client.post(f"{base}/provenance", headers=auth, json={"commit": "a" * 40, "sign": False})
    assert statuses()["provenance"] == "unverified"
    client.post(f"{base}/provenance", headers=auth, json={"commit": "a" * 40})
    assert statuses()["provenance"] == "failed"  # the demo builder is not trusted yet

    policy = client.post(
        "/api/policies",
        headers=auth,
        json={
            "name": "release",
            "mode": "enforced",
            "rules": {
                "required_scans": ["sbom"],
                "trusted_builders": ["https://supplyguard.local/builders/demo"],
            },
        },
    ).json()
    client.patch(f"/api/projects/{pid}", headers=auth, json={"policy_id": policy["data"]["id"]})
    assert statuses()["provenance"] == "verified"

    def evaluate():
        return client.post(
            f"/api/projects/{pid}/gate", headers=auth, json={"artifact_id": artifact["id"]}
        ).json()["data"]

    run_scan(client, auth, pid, "sbom")  # not bound to this artifact
    assert [v["rule"] for v in evaluate()["result"]["violations"]] == ["sbom_required"]
    run_scan(client, auth, pid, "sbom", "release.bin", artifact_id=artifact["id"])
    passed = evaluate()
    assert passed["decision"] == "PASS" and passed["deployment_eligible"], passed["result"]

    release.write_bytes(b"tampered")
    tampered = evaluate()
    assert tampered["decision"] == "FAIL"
    assert {"artifact_signature", "provenance"} <= {v["rule"] for v in tampered["result"]["violations"]}


@needs("trivy", "grype")
def test_unavailable_vulnerability_database_is_not_run(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "trivy_cache_dir", tmp_path / "t")
    monkeypatch.setattr(get_settings(), "grype_db_cache_dir", tmp_path / "g")
    with pytest.raises(runner.ToolUnavailable):
        tools.dependencies(SAMPLES / "insecure-service")


def test_gate_fails_closed_without_opa(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "tools_dir", tmp_path)
    result = gate.evaluate(
        gate.build_input(policy=gate.DEFAULT_POLICY, scans={}, findings=[], sbom_present=True)
    )
    assert result["decision"] == "REVIEW_REQUIRED" and result["blocking"]
    assert not result["deployment_eligible"]
