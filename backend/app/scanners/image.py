"""Reads configuration from a `docker save` archive without extracting it."""

import json
import tarfile
from pathlib import Path

from .findings import RawFinding
from .parsers import ReportError

SECRET_ENV_WORDS = ("PASSWORD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY")


def _member(archive: tarfile.TarFile, name: str) -> dict | list:
    info = archive.getmember(name)
    if not info.isfile() or info.size > 2_000_000:
        raise ReportError(f"unexpected image archive entry: {name}")
    return json.load(archive.extractfile(info))


def inspect(path: Path) -> dict:
    try:
        with tarfile.open(path) as archive:
            manifest = _member(archive, "manifest.json")[0]
            config = _member(archive, manifest["Config"])
    except (tarfile.TarError, KeyError, IndexError, json.JSONDecodeError) as exc:
        raise ReportError("not a docker-archive image") from exc
    runtime = config.get("config") or {}
    labels = runtime.get("Labels") or {}
    digest = manifest["Config"].rsplit("/", 1)[-1].removesuffix(".json")
    return {
        "image_id": f"sha256:{digest}",
        "os": config.get("os"),
        "architecture": config.get("architecture"),
        "user": runtime.get("User") or "",
        "exposed_ports": sorted(runtime.get("ExposedPorts") or {}),
        # Names only: values may hold credentials.
        "env_names": [e.split("=", 1)[0] for e in runtime.get("Env") or []],
        "base_image": labels.get("org.opencontainers.image.base.name"),
        "has_healthcheck": bool(runtime.get("Healthcheck")),
        "layers": len(manifest.get("Layers") or []),
        "tags": manifest.get("RepoTags") or [],
    }


def config_findings(meta: dict, target: str) -> list[RawFinding]:
    def finding(rule: str, title: str, level: str, fix: str, detail: str | None = None):
        return RawFinding(
            "container",
            rule,
            title,
            level,
            package=detail,
            location=target,
            remediation=fix,
            tools=["image-inspect"],
        )

    found = []
    if meta["user"].split(":")[0] in ("", "0", "root"):
        found.append(finding("IMG_ROOT_USER", "Image runs as root", "HIGH", "Set a non-root USER."))
    for name in meta["env_names"]:
        if any(word in name.upper() for word in SECRET_ENV_WORDS):
            found.append(
                finding(
                    "IMG_SECRET_ENV",
                    "Credential-like variable baked into image",
                    "HIGH",
                    "Inject secrets at runtime, not with ENV.",
                    name,
                )
            )
    if "22/tcp" in meta["exposed_ports"]:
        found.append(finding("IMG_SSH_PORT", "Image exposes SSH", "MEDIUM", "Remove the SSH server."))
    if not meta["has_healthcheck"]:
        found.append(finding("IMG_NO_HEALTHCHECK", "No HEALTHCHECK defined", "LOW", "Add a HEALTHCHECK."))
    return found
