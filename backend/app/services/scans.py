"""Scan execution: a PostgreSQL-backed queue, result storage and the finding lifecycle."""

import logging
import threading
import traceback
from datetime import timedelta
from hashlib import sha256

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import SessionLocal
from ..models import Artifact, Finding, FindingEvent, Project, Sbom, Scan, now
from ..scanners import runner, tools
from ..scanners.findings import RawFinding
from ..scanners.masking import mask
from ..scanners.parsers import ReportError
from . import paths

log = logging.getLogger("supplyguard.scans")

TOOL_NAMES = {
    "dependencies": "trivy+grype",
    "secrets": "gitleaks",
    "iac": "checkov",
    "image": "trivy+grype",
    "sbom": "syft",
}


def is_archive(target: str) -> bool:
    return target.endswith(".tar")


def validate_target(project: Project, kind: str, target: str, artifact: Artifact | None = None) -> str:
    """Raises ReportError or PathError for a target that may not be scanned."""
    if artifact:
        # An SBOM is only linked to a digest if it was generated from that exact file.
        if target != artifact.path:
            raise paths.PathError(f"an artifact SBOM must scan the artifact file itself: {artifact.path}")
        paths.resolve(project.key, target)
    elif kind in ("image", "sbom") and is_archive(target):
        paths.resolve(project.key, target)
    elif kind == "image":
        tools.check_image_ref(target)
    else:
        if not paths.resolve(project.key, target).is_dir():
            raise paths.PathError("target must be a directory")
    return target


def file_target(project_key: str, kind: str, target: str, artifact: bool = False):
    """The single file a scan reads, or None for directory and registry targets."""
    if artifact or (kind in ("image", "sbom") and is_archive(target)):
        return paths.resolve(project_key, target)
    return None


def execute(project_key: str, kind: str, target: str, artifact: bool = False) -> tools.Outcome:
    if artifact and not is_archive(target):
        return tools.sbom(f"file:{paths.resolve(project_key, target)}")
    if kind in ("image", "sbom") and is_archive(target):
        archive = paths.resolve(project_key, target)
        if kind == "image":
            return tools.container(target, archive)
        return tools.sbom(f"docker-archive:{archive}")
    if kind == "image":
        return tools.container(target, None)
    directory = paths.resolve(project_key, target)
    paths.reject_escaping_links(directory)
    if kind == "sbom":
        return tools.sbom(f"dir:{directory}")
    return {"dependencies": tools.dependencies, "secrets": tools.secrets, "iac": tools.iac}[kind](directory)


def store_findings(db: Session, scan: Scan, findings: list[RawFinding], complete: bool) -> dict:
    """Upsert by fingerprint. Only a complete scan may mark unseen findings resolved."""
    existing = {
        f.fingerprint: f for f in db.scalars(select(Finding).where(Finding.project_id == scan.project_id))
    }
    seen, new = set(), 0
    events: list[tuple[Finding, str]] = []
    for raw in findings:
        # One record per place it was seen, so a clean image scan cannot resolve a source finding.
        # CI reports are kept apart, so a CI submission cannot resolve what the server itself found.
        origin = "ci|" if scan.source == "ci" else ""
        fingerprint = sha256(f"{origin}{scan.kind}|{scan.target}|{raw.fingerprint}".encode()).hexdigest()
        data = raw.to_dict()
        for key in ("title", "location", "remediation", "package"):
            data[key] = mask(data[key])
        row = existing.get(fingerprint)
        if row is None:
            row = Finding(
                project_id=scan.project_id,
                fingerprint=fingerprint,
                scan_kind=scan.kind,
                target=scan.target,
                first_scan_id=scan.id,
                last_scan_id=scan.id,
                source=scan.source or "server",
                **data,
            )
            db.add(row)
            existing[fingerprint] = row
            new += 1
            events.append((row, "detected"))
        else:
            for key in ("severity", "fixed_version", "remediation", "tools", "title"):
                setattr(row, key, data[key])
            row.last_scan_id, row.last_seen = scan.id, now()
            if row.status == "resolved":
                row.status, row.status_note = "open", "Reopened: detected again."
                events.append((row, "reopened"))
        seen.add(fingerprint)
    resolved = 0
    if complete:
        for key, row in existing.items():
            if (
                key not in seen
                and row.scan_kind == scan.kind
                and row.source == (scan.source or "server")
                and row.target == scan.target
                and row.status != "resolved"
            ):
                row.status, row.status_note = "resolved", f"Not detected by scan {scan.id}."
                events.append((row, "resolved"))
                resolved += 1
    db.flush()
    db.add_all(
        FindingEvent(finding_id=row.id, scan_id=scan.id, action=action, actor=scan.requested_by)
        for row, action in events
    )
    by_severity: dict[str, int] = {}
    for raw in findings:
        by_severity[raw.severity] = by_severity.get(raw.severity, 0) + 1
    return {"findings": len(seen), "new": new, "resolved": resolved, "by_severity": by_severity}


def store_outcome(db: Session, scan: Scan, outcome: tools.Outcome, artifact_digest: str | None = None):
    complete = not outcome.summary.get("engines_failed") and not outcome.not_run
    summary = dict(outcome.summary)
    if outcome.sbom:
        version = (
            db.scalar(
                select(func.coalesce(func.max(Sbom.version), 0)).where(Sbom.project_id == scan.project_id)
            )
            + 1
        )
        documents = outcome.sbom["documents"]
        db.add(
            Sbom(
                project_id=scan.project_id,
                scan_id=scan.id,
                version=version,
                target=scan.target,
                commit=scan.commit,
                artifact_digest=artifact_digest,
                documents=documents,
                sha256=sha256(documents["cyclonedx"].encode()).hexdigest(),
                components=outcome.sbom["components"],
                dependency_edges=outcome.sbom["edges"],
            )
        )
        summary["sbom_version"] = version
    else:
        summary |= store_findings(db, scan, outcome.findings, complete)
    scan.summary = summary
    scan.tool = outcome.tool
    scan.status = "not_run" if outcome.not_run else "succeeded"
    scan.error, scan.finished_at = mask(outcome.not_run), now()


def claim(db: Session) -> Scan | None:
    """Take one queued scan. SKIP LOCKED lets several workers share the queue."""
    stale = now() - timedelta(seconds=get_settings().scan_timeout_seconds * 3)
    for lost in db.scalars(
        select(Scan)
        .where(Scan.status == "running", Scan.started_at < stale)
        .with_for_update(skip_locked=True)
    ):
        lost.status = "queued" if lost.attempts < get_settings().max_attempts else "failed"
        lost.error = "worker stopped while the scan was running"
    scan = db.scalar(
        select(Scan)
        .where(Scan.status == "queued")
        .order_by(Scan.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if scan:
        scan.status, scan.started_at = "running", now()
        scan.attempts += 1
    db.commit()
    return scan


def process_one(session_factory=SessionLocal) -> bool:
    with session_factory() as db:
        scan = claim(db)
        if not scan:
            return False
        project = db.get(Project, scan.project_id)
        digest = None
        artifact_id = scan.summary.get("artifact_id")
        try:
            if artifact_id:
                digest = db.get(Artifact, artifact_id).digest
            path = file_target(project.key, scan.kind, scan.target, bool(artifact_id))
            before = paths.sha256_file(path) if path else None
            if digest and before != digest:
                raise paths.PathError("artifact content no longer matches its registered digest")
            outcome = execute(project.key, scan.kind, scan.target, bool(artifact_id))
            if path and paths.sha256_file(path) != before:
                raise paths.PathError("the scanned file changed while it was being scanned")
            scan.target_digest = before
            outcome.version = outcome.version or tools.version_of(outcome.tool.split("+")[0])
            scan.tool_version = outcome.version
            store_outcome(db, scan, outcome, digest)
        except runner.ToolUnavailable as exc:
            scan.status, scan.error, scan.finished_at = "not_run", mask(str(exc)), now()
        except (runner.ToolError, ReportError, paths.PathError) as exc:
            retry = getattr(exc, "retryable", False) or isinstance(exc, runner.ToolTimeout)
            again = retry and scan.attempts < get_settings().max_attempts
            scan.status = "queued" if again else "failed"
            scan.error, scan.finished_at = mask(str(exc))[:1000], None if again else now()
        except Exception:
            db.rollback()
            log.error("scan %s crashed: %s", scan.id, mask(traceback.format_exc()))
            scan = db.get(Scan, scan.id)
            scan.status, scan.error, scan.finished_at = "failed", "internal error; see server log", now()
        db.commit()
        return True


def worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            if not process_one():
                stop.wait(1.0)
        except Exception:
            log.error("worker error: %s", mask(traceback.format_exc()))
            stop.wait(5.0)
