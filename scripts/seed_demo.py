"""Registers the two sample projects through the API and queues real scans.

usage: SUPPLYGUARD_PASSWORD=... python scripts/seed_demo.py <admin-username> <workspace-dir> [api-url]
"""

import json
import os
import secrets
import shutil
import string
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(username: str, workspace: str, api: str = "http://127.0.0.1:8000") -> None:
    token = None

    def call(path: str, body: dict | None = None, method: str | None = None):
        request = urllib.request.Request(  # noqa: S310
            f"{api}/api{path}", method=method or ("POST" if body is not None else "GET")
        )
        request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        data = json.dumps(body).encode() if body is not None else None
        with urllib.request.urlopen(request, data) as response:  # noqa: S310
            return json.load(response)["data"]

    token = call("/auth/login", {"username": username, "password": os.environ["SUPPLYGUARD_PASSWORD"]})[
        "token"
    ]
    for key, name in (
        ("insecure-service", "Insecure Service (demo)"),
        ("hardened-service", "Hardened Service (demo)"),
    ):
        project = call(
            "/projects",
            {
                "key": key,
                "name": name,
                "owner": username,
                "technologies": ["python"],
                "repository_url": f"https://github.com/example/{key}",
            },
        )
        target = Path(workspace) / key
        shutil.copytree(ROOT / "samples" / key, target, dirs_exist_ok=True)
        if key == "insecure-service":
            # A fake token made now, so no secret-like string is ever committed.
            fake = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
            (target / "settings.py").write_text(f'GITHUB_TOKEN = "ghp_{fake}"\n')
        for kind in ("secrets", "iac", "sbom", "dependencies"):
            call(f"/projects/{project['id']}/scans", {"kind": kind, "target": "."})
    print("registered 2 projects and queued 8 scans")


if __name__ == "__main__":
    main(*sys.argv[1:])
