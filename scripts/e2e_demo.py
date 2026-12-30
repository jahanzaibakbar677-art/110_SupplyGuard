"""End-to-end demonstration against a live API and worker, using the real tools.

Starts the API itself with a throwaway signing key. Needs an EMPTY PostgreSQL database in
SUPPLYGUARD_DATABASE_URL, the scanners on PATH, and a Docker daemon.

usage: python scripts/e2e_demo.py [--output demo-output/e2e.json]
"""

import argparse
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
API = "http://127.0.0.1:8765"
BUILDER = "https://supplyguard.local/builders/demo"


class Client:
    token = None

    def call(self, path, body=None, method=None, raw=False):
        request = urllib.request.Request(  # noqa: S310
            f"{API}{path}", method=method or ("GET" if body is None else "POST")
        )
        request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        data = None if body is None else json.dumps(body).encode()
        try:
            with urllib.request.urlopen(request, data) as response:  # noqa: S310
                payload = response.read()
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"{method or ''} {path}: {exc.code} {exc.read().decode()}") from None
        return payload.decode() if raw else json.loads(payload)["data"]


def sh(*command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def build_image(sample: str, work: Path, archive: Path) -> None:
    context = work / f"ctx-{sample}"
    (context / "site-packages").mkdir(parents=True)
    shutil.copy(ROOT / "samples" / sample / "app.py", context / "app.py")
    kind = sample.split("-")[0]
    if kind == "insecure":
        # Real packages at the sample's pinned versions, so the image has an inventory.
        sh(
            sys.executable,
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-deps",
            "--target",
            str(context / "site-packages"),
            "-r",
            str(ROOT / "samples" / sample / "requirements.txt"),
        )
    tag = f"supplyguard-demo/{sample}:e2e"
    dockerfile = (
        ROOT / "samples" / "images" / "insecure.Dockerfile"
        if kind == "insecure"
        else ROOT / "samples" / sample / "Dockerfile"
    )
    sh("docker", "build", "--quiet", "-f", str(dockerfile), "-t", tag, str(context))
    sh("docker", "save", "-o", str(archive), tag)


def commit_of(source: Path, work: Path) -> str:
    """A real git commit id for the sample's content."""
    repo = work / f"repo-{source.name}"
    shutil.copytree(source, repo)
    env = os.environ | {
        "GIT_AUTHOR_NAME": "demo",
        "GIT_AUTHOR_EMAIL": "demo@example.invalid",
        "GIT_COMMITTER_NAME": "demo",
        "GIT_COMMITTER_EMAIL": "demo@example.invalid",
    }
    sh("git", "init", "-q", cwd=repo)
    sh("git", "add", "-A", cwd=repo)
    sh("git", "commit", "-qm", "sample", cwd=repo, env=env)
    return sh("git", "rev-parse", "HEAD", cwd=repo)


def scan(client, project_id, kind, target=".", **extra):
    queued = client.call(f"/api/projects/{project_id}/scans", {"kind": kind, "target": target, **extra})
    for _ in range(600):
        current = next(
            s
            for s in client.call(f"/api/scans?project_id={project_id}&page_size=100")
            if s["id"] == queued["id"]
        )
        if current["status"] not in ("queued", "running"):
            return current
        time.sleep(0.5)
    raise SystemExit(f"scan {queued['id']} did not finish")


def project_run(client, sample, work, workspace, public_key, record):
    key = sample
    project = client.call(
        "/api/projects",
        {
            "key": key,
            "name": f"{sample} (demo)",
            "owner": "demo-admin",
            "technologies": ["python"],
            "repository_url": f"https://github.com/example/{key}",
        },
    )
    pid, folder = project["id"], workspace / key
    shutil.copytree(ROOT / "samples" / sample, folder, dirs_exist_ok=True)
    if sample == "insecure-service":
        token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
        (folder / "settings.py").write_text(f'GITHUB_TOKEN = "{token}"\n')
    else:
        token = None
    commit = commit_of(folder, work)
    build_image(sample, work, folder / "image.tar")
    out = record[sample] = {"commit": commit, "scans": {}, "gates": {}}

    artifact = client.call(
        f"/api/projects/{pid}/artifacts", {"name": "image", "path": "image.tar", "commit": commit}
    )
    out["digest"] = artifact["digest"]
    for kind, target, extra in (
        ("dependencies", ".", {}),
        ("secrets", ".", {}),
        ("iac", ".", {}),
        ("image", "image.tar", {}),
        ("sbom", "image.tar", {"artifact_id": artifact["id"]}),
    ):
        result = scan(client, pid, kind, target, commit=commit, **extra)
        out["scans"][kind] = {
            "status": result["status"],
            "tool": result["tool"],
            "version": result["tool_version"],
            "error": (result["error"] or "")[:200],
            "summary": {k: v for k, v in result["summary"].items() if k != "image"},
        }

    sbom = client.call(f"/api/projects/{pid}/sboms")[0]
    if sbom["artifact_digest"] != artifact["digest"]:
        raise SystemExit("SBOM is not linked to the artifact digest")
    documents = {
        f: json.loads(client.call(f"/api/sboms/{sbom['id']}/download?format={f}", raw=True))
        for f in sbom["formats"]
    }
    out["sbom"] = {
        "components": sbom["component_count"],
        "formats": sbom["formats"],
        "cyclonedx": documents["cyclonedx"]["specVersion"],
        "spdx": documents["spdx"]["spdxVersion"],
        "linked_to_digest": True,
        "names": [c["name"] for c in client.call(f"/api/sboms/{sbom['id']}/components?page_size=100")],
    }
    out["correlation"] = client.call(f"/api/sboms/{sbom['id']}/correlate", {})["status"]

    client.call(f"/api/artifacts/{artifact['id']}/sign", {})

    def verify():
        history = client.call(f"/api/artifacts/{artifact['id']}/verify", {})["verifications"]
        return {v["kind"]: v["status"] for v in reversed(history)}

    out["before_trust"] = verify()
    client.call(f"/api/projects/{pid}/signers", {"name": "demo-key", "kind": "key", "public_key": public_key})
    client.call(f"/api/artifacts/{artifact['id']}/provenance", {"commit": commit})

    def gate(label, policy, **body):
        made = client.call("/api/policies", {"name": f"{key}-{label}"[:80], **policy})
        client.call(f"/api/projects/{pid}", {"policy_id": made["id"]}, method="PATCH")
        run = client.call(f"/api/projects/{pid}/gate", {"artifact_id": artifact["id"], **body})
        out["gates"][label] = {
            "decision": run["decision"],
            "eligible": run["deployment_eligible"],
            "violations": [v["rule"] for v in run["result"]["violations"]],
            "reviews": [v["rule"] for v in run["result"]["reviews"]],
        }
        return run

    release = json.loads((ROOT / "ci" / "policies" / "release.json").read_text())
    release["rules"]["trusted_builders"] = [BUILDER]
    # Used because no vulnerability database is reachable offline. It does NOT check vulnerabilities.
    offline = {"mode": "enforced", "rules": release["rules"] | {"required_scans": ["secrets", "iac", "sbom"]}}
    gate("release", release)
    gate("offline", offline)
    out["after_trust"] = verify()
    gate("wrong-commit", offline, commit="0" * 40)
    gate("advisory", offline | {"mode": "advisory"}, commit="0" * 40)
    with (folder / "image.tar").open("ab") as handle:
        handle.write(b"tampered")
    gate("tampered", offline)

    listed = client.call(f"/api/findings?project_id={pid}&page_size=100", raw=True)
    out["findings"] = {}
    for item in json.loads(listed)["data"]:
        out["findings"][item["category"]] = out["findings"].get(item["category"], 0) + 1
    if token:
        exported = client.call(f"/api/findings/export?project_id={pid}", raw=True)
        out["secret_value_absent_from_api"] = token not in listed and token not in exported


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(ROOT / "demo-output" / "e2e.json"))
    args = parser.parse_args()
    if not os.environ.get("SUPPLYGUARD_DATABASE_URL"):
        raise SystemExit("set SUPPLYGUARD_DATABASE_URL to an empty database")
    with tempfile.TemporaryDirectory(prefix="sg-e2e-") as tmp:
        work = Path(tmp)
        password, key_password = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
        sh(
            "cosign",
            "generate-key-pair",
            "--output-key-prefix",
            str(work / "demo"),
            env=os.environ | {"COSIGN_PASSWORD": key_password},
        )
        env = os.environ | {
            "SUPPLYGUARD_JWT_SECRET": secrets.token_urlsafe(48),
            "SUPPLYGUARD_WORKSPACE_ROOT": str(work / "workspace"),
            "SUPPLYGUARD_COSIGN_KEY": str(work / "demo.key"),
            "SUPPLYGUARD_COSIGN_PASSWORD": key_password,
            "SUPPLYGUARD_NEW_PASSWORD": password,
        }
        sh(sys.executable, "-m", "alembic", "upgrade", "head", cwd=BACKEND, env=env)
        sh(sys.executable, "-m", "app.cli", "create-user", "demo-admin", cwd=BACKEND, env=env)
        with (work / "api.log").open("w") as log:
            server = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.main:app", "--port", "8765"],
                cwd=BACKEND,
                env=env,
                stdout=log,
                stderr=log,
            )
        try:
            client, record = Client(), {}
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{API}/health", timeout=2)  # noqa: S310
                    break
                except OSError:
                    time.sleep(0.5)
            client.token = client.call("/api/auth/login", {"username": "demo-admin", "password": password})[
                "token"
            ]
            public = (work / "demo.pub").read_text()
            for sample in ("insecure-service", "hardened-service"):
                project_run(client, sample, work, work / "workspace", public, record)
        finally:
            server.terminate()
            server.wait(timeout=30)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2))
    print(json.dumps(record, indent=1))


if __name__ == "__main__":
    main()
