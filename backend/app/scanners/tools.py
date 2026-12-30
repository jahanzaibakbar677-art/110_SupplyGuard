"""Adapters: each builds a fixed argument vector for one scanner and parses its report."""

import json
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from ..config import get_settings
from ..services import paths
from . import image as image_inspect
from . import parsers, runner
from .findings import RawFinding, merge

_IMAGE_REF = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}(:[\w][\w.-]{0,127})?(@sha256:[a-f0-9]{64})?$")
_DB_ERRORS = ("database", "vulnerability db", "--skip-db-update", "no such host", "forbidden", "download")


@dataclass
class Outcome:
    tool: str
    findings: list[RawFinding] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    version: str | None = None
    sbom: dict | None = None
    not_run: str | None = None  # why part of the scan could not run; findings are still kept


def check_image_ref(ref: str) -> str:
    """Only registry references under an operator-approved prefix may be pulled."""
    allowed = [a.strip().rstrip("/") for a in get_settings().allowed_registries.split(",") if a.strip()]
    if not _IMAGE_REF.match(ref) or ".." in ref:
        raise parsers.ReportError("invalid image reference")
    if not any(ref.startswith(prefix + "/") for prefix in allowed):
        raise parsers.ReportError("image registry is not in SUPPLYGUARD_ALLOWED_REGISTRIES")
    return ref


def version_of(tool: str) -> str | None:
    args = {"gitleaks": ["version"], "opa": ["version"], "cosign": ["version"]}.get(tool, ["--version"])
    try:
        out = runner.run(tool, args, timeout=60).stdout
    except runner.ToolError:
        return None
    match = re.search(r"\d+\.\d+\.\d+", out)
    return match.group(0) if match else None


def _scan(tool: str, args: list[str], env: dict | None = None, ok=(0,)) -> runner.Result:
    try:
        return runner.run(tool, args, env=env, ok_codes=ok)
    except (runner.ToolUnavailable, runner.ToolTimeout):
        raise
    except runner.ToolError as exc:
        if any(marker in str(exc).lower() for marker in _DB_ERRORS):
            # A missing database means nothing was checked: never report that as clean.
            raise runner.ToolUnavailable(f"{tool} could not load its vulnerability database") from exc
        raise


def trivy(target: Path | str, mode: str) -> Outcome:
    """mode: fs (directory), archive (docker-archive file) or image (registry reference)."""
    settings = get_settings()
    args = ["fs"] if mode == "fs" else ["image"]
    args += ["--scanners", "vuln", "--format", "json", "--quiet"]
    if settings.trivy_cache_dir:
        args += ["--cache-dir", str(settings.trivy_cache_dir)]
    if settings.offline_scanners:
        args += ["--skip-db-update", "--skip-java-db-update", "--offline-scan"]
    if mode == "archive":
        args += ["--input", str(target)]
    else:
        args += ["--", str(target)]
    data = parsers.load(_scan("trivy", args).stdout)
    return Outcome("trivy", parsers.parse_trivy(data))


def grype(source: str) -> Outcome:
    """source is a grype scheme string built by us: dir:, docker-archive:, registry: or sbom:."""
    settings = get_settings()
    env = {"GRYPE_CHECK_FOR_APP_UPDATE": "false"}
    if settings.grype_db_cache_dir:
        env["GRYPE_DB_CACHE_DIR"] = str(settings.grype_db_cache_dir)
    if settings.offline_scanners:
        env["GRYPE_DB_AUTO_UPDATE"] = "false"
    data = parsers.load(_scan("grype", [source, "-o", "json"], env).stdout)
    return Outcome("grype", parsers.parse_grype(data))


def combine(scans: list) -> Outcome:
    """Run Trivy and Grype. Success needs at least one; the summary records which ran."""
    outcomes, errors = [], {}
    for name, call in scans:
        try:
            outcomes.append(call())
        except runner.ToolError as exc:
            errors[name] = exc
    if not outcomes:
        first = next(iter(errors.values()))
        message = "; ".join(str(e) for e in errors.values())
        raise type(first)(message)
    return Outcome(
        "+".join(o.tool for o in outcomes),
        merge([f for o in outcomes for f in o.findings]),
        {"engines_run": [o.tool for o in outcomes], "engines_failed": {k: str(v) for k, v in errors.items()}},
    )


def dependencies(directory: Path) -> Outcome:
    return combine([("trivy", lambda: trivy(directory, "fs")), ("grype", lambda: grype(f"dir:{directory}"))])


def container(target: str, archive: Path | None) -> Outcome:
    if archive:
        meta = image_inspect.inspect(archive)
        calls = [
            ("trivy", lambda: trivy(archive, "archive")),
            ("grype", lambda: grype(f"docker-archive:{archive}")),
        ]
    else:
        ref = check_image_ref(target)
        meta = None
        calls = [("trivy", lambda: trivy(ref, "image")), ("grype", lambda: grype(f"registry:{ref}"))]
    try:
        outcome = combine(calls)
    except runner.ToolUnavailable as exc:
        if not meta:
            raise
        # The configuration checks are real results, but the image was not vulnerability scanned.
        outcome = Outcome("image-inspect", summary={"engines_run": ["image-inspect"]}, not_run=str(exc))
    if meta:
        outcome.findings += image_inspect.config_findings(meta, target)
        outcome.summary["image"] = meta
    return outcome


def secrets(directory: Path) -> Outcome:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp, "gitleaks.json")
        directory = paths.without_scanner_config(directory, Path(tmp, "source"))
        # --redact=100 keeps secret values out of the report file itself.
        runner.run(
            "gitleaks",
            [
                "dir",
                str(directory),
                "--redact=100",
                "--ignore-gitleaks-allow",
                "--no-banner",
                "--report-format",
                "json",
                "--report-path",
                str(report),
                "--exit-code",
                "0",
                "--log-level",
                "error",
            ],
        )
        data = parsers.load(report.read_text() or "[]")
    return Outcome("gitleaks", parsers.parse_gitleaks(data, str(directory)))


def iac(directory: Path) -> Outcome:
    with tempfile.TemporaryDirectory() as tmp:
        return _checkov(paths.without_scanner_config(directory, Path(tmp, "source")))


def _checkov(directory: Path) -> Outcome:
    result = runner.run(
        "checkov",
        [
            "-d",
            str(directory),
            "-o",
            "json",
            "--quiet",
            "--skip-download",
            "--framework",
            "terraform",
            "kubernetes",
            "dockerfile",
            "cloudformation",
            "github_actions",
        ],
        env={"BC_SKIP_MAPPING": "TRUE", "ANONYMIZED_TELEMETRY": "false"},
        ok_codes=(0, 1),
    )
    findings, totals = parsers.parse_checkov(parsers.load(result.stdout))
    return Outcome("checkov", merge(findings), totals)


def sbom(source: str) -> Outcome:
    with tempfile.TemporaryDirectory() as tmp:
        cdx, spdx = Path(tmp, "cdx.json"), Path(tmp, "spdx.json")
        runner.run(
            "syft",
            ["scan", source, "-q", "-o", f"cyclonedx-json={cdx}", "-o", f"spdx-json={spdx}"],
            env={"SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
        limit = get_settings().max_report_bytes
        if max(cdx.stat().st_size, spdx.stat().st_size) > limit:
            raise runner.ToolError("SBOM exceeds the size limit")
        documents = {"cyclonedx": cdx.read_text(), "spdx": spdx.read_text()}
    components, edges = parsers.parse_cyclonedx(json.loads(documents["cyclonedx"]))
    return Outcome(
        "syft",
        summary={"components": len(components)},
        sbom={"documents": documents, "components": components, "edges": edges},
    )
