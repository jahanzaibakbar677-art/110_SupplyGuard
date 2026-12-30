import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import schemas, security
from ..db import get_db
from ..models import Artifact, Finding, FindingEvent, Project, Sbom, Scan, now
from ..scanners import parsers, tools
from ..scanners.findings import SEVERITIES, merge
from ..scanners.masking import mask
from ..services import paths, scans
from ..services.audit import record
from .common import Page, ok, paginate, row

router = APIRouter()
EXPECTED_TOOLS = {
    "dependencies": {"trivy", "grype"},
    "image": {"trivy", "grype"},
    "secrets": {"gitleaks"},
    "iac": {"checkov"},
    "sbom": {"syft"},
}


@router.post("/projects/{project_id}/scans", status_code=202)
def queue_scan(
    project_id: int,
    body: schemas.ScanIn,
    actor=Depends(security.require("admin", "security", "developer")),
    db: Session = Depends(get_db),
):
    project = security.project_or_404(db, actor, project_id, write=True)
    artifact, summary = None, {}
    if body.artifact_id:
        artifact = db.get(Artifact, body.artifact_id)
        if body.kind != "sbom" or not artifact or artifact.project_id != project.id:
            raise HTTPException(422, "artifact_id is only valid for an SBOM of this project's artifact")
        summary = {"artifact_id": artifact.id}
    try:
        scans.validate_target(project, body.kind, body.target, artifact)
    except (paths.PathError, parsers.ReportError) as exc:
        raise HTTPException(422, str(exc)) from None
    scan = Scan(
        project_id=project.id,
        kind=body.kind,
        tool=scans.TOOL_NAMES[body.kind],
        target=body.target,
        commit=body.commit,
        requested_by=actor.name,
        summary=summary,
    )
    db.add(scan)
    record(db, actor.name, "scan.queue", project.key, kind=body.kind)
    db.commit()
    return ok(row(scan))


def parse_reports(body: schemas.IngestIn) -> tools.Outcome:
    expected = EXPECTED_TOOLS[body.kind]
    given = [r.tool for r in body.reports]
    if len(set(given)) != len(given) or not set(given) <= expected:
        raise parsers.ReportError(f"{body.kind} accepts one report each from: {', '.join(sorted(expected))}")
    if body.kind == "sbom":
        data = body.reports[0].report
        components, edges = parsers.parse_cyclonedx(data)
        document = parsers.json.dumps(data, sort_keys=True)
        return tools.Outcome(
            "syft",
            summary={"components": len(components)},
            sbom={"documents": {"cyclonedx": document}, "components": components, "edges": edges},
        )
    findings, summary = [], {}
    for item in body.reports:
        if item.tool == "trivy":
            findings += parsers.parse_trivy(item.report)
        elif item.tool == "grype":
            findings += parsers.parse_grype(item.report)
        elif item.tool == "gitleaks":
            findings += parsers.parse_gitleaks(item.report)
        else:
            failed, summary = parsers.parse_checkov(item.report)
            findings += failed
    missing = expected - set(given)
    summary["engines_run"] = sorted(given)
    summary["engines_failed"] = {t: "no report submitted" for t in missing}
    return tools.Outcome("+".join(sorted(given)), merge(findings), summary)


@router.post("/projects/{project_id}/ingest", status_code=201)
def ingest(
    project_id: int,
    body: schemas.IngestIn,
    actor=Depends(security.require("admin", "security", "ci")),
    db: Session = Depends(get_db),
):
    """Store reports produced in CI. They are marked source=ci: the server did not run them."""
    project = security.project_or_404(db, actor, project_id, write=True)
    try:
        paths.check_relative(body.target)
        outcome = parse_reports(body)
    except (parsers.ReportError, paths.PathError, KeyError, TypeError, AttributeError) as exc:
        message = str(exc) if isinstance(exc, ValueError) else "report has an unexpected structure"
        raise HTTPException(422, message) from None
    digest = None
    if body.artifact_id:
        artifact = db.get(Artifact, body.artifact_id)
        if body.kind not in ("sbom", "image") or not artifact or artifact.project_id != project.id:
            raise HTTPException(422, "artifact_id is only valid for an SBOM or image scan of this project")
        digest = artifact.digest
    scan = Scan(
        project_id=project.id,
        kind=body.kind,
        tool=outcome.tool,
        target=body.target,
        source="ci",
        target_digest=digest,
        commit=body.commit,
        requested_by=actor.name,
        status="running",
        started_at=now(),
    )
    db.add(scan)
    db.flush()
    scans.store_outcome(db, scan, outcome, digest)
    record(db, actor.name, "scan.ingest", project.key, kind=body.kind, scan=scan.id)
    db.commit()
    return ok(row(scan))


@router.get("/scans")
def list_scans(
    project_id: int | None = None,
    kind: str = "",
    status: str = "",
    page: Page = Depends(),
    actor=Depends(security.humans),
    db: Session = Depends(get_db),
):
    query = select(Scan).join(Project).order_by(Scan.id.desc())
    if actor.role == "developer":
        query = query.where(Project.owner == actor.name)
    if project_id:
        query = query.where(Scan.project_id == project_id)
    if kind:
        query = query.where(Scan.kind == kind)
    if status:
        query = query.where(Scan.status == status)
    return paginate(db, query, page)


def findings_query(
    project_id: int | None = None,
    category: str = "",
    severity: str = "",
    status: str = "",
    q: str = "",
    actor=Depends(security.humans),
):
    """The filtered, authorised query behind both the list and the export."""
    query = select(Finding).join(Project)
    if actor.role == "developer":
        query = query.where(Project.owner == actor.name)
    for column, value in (
        (Finding.project_id, project_id),
        (Finding.category, category),
        (Finding.severity, severity),
        (Finding.status, status),
    ):
        if value:
            query = query.where(column == value)
    if q:
        query = query.where(
            or_(
                *(
                    c.icontains(q, autoescape=True)
                    for c in (Finding.rule_id, Finding.title, Finding.package, Finding.location)
                )
            )
        )
    return query.order_by(*[(Finding.severity == s).desc() for s in SEVERITIES], Finding.id.desc())


@router.get("/findings")
def list_findings(query=Depends(findings_query), page: Page = Depends(), db: Session = Depends(get_db)):
    return paginate(db, query, page)


EXPORT_LIMIT = 5000
EXPORT_COLUMNS = (
    "project_id category severity rule_id title package installed_version fixed_version location line "
    "status source first_seen last_seen"
).split()


def csv_safe(value) -> str:
    """Stops a spreadsheet treating scanner-supplied text as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


@router.get("/findings/export")
def export_findings(query=Depends(findings_query), db: Session = Depends(get_db)):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(EXPORT_COLUMNS)
    for f in db.scalars(query.limit(EXPORT_LIMIT)):
        writer.writerow([csv_safe(getattr(f, name)) for name in EXPORT_COLUMNS])
    return Response(
        out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="findings.csv"'},
    )


@router.get("/findings/{finding_id}/history")
def finding_history(finding_id: int, actor=Depends(security.humans), db: Session = Depends(get_db)):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "finding not found")
    security.project_or_404(db, actor, finding.project_id)
    events = db.scalars(
        select(FindingEvent).where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.id)
    )
    return ok([row(e) for e in events])


@router.get("/projects/{project_id}/scanner-comparison")
def scanner_comparison(project_id: int, actor=Depends(security.humans), db: Session = Depends(get_db)):
    """Which unresolved vulnerabilities Trivy and Grype agree on."""
    security.project_or_404(db, actor, project_id)
    seen: dict[tuple, dict] = {}
    for f in db.scalars(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.category == "vulnerability",
            Finding.status != "resolved",
        )
    ):
        key = (f.rule_id, f.package, f.installed_version)
        item = seen.setdefault(
            key,
            {
                "rule_id": f.rule_id,
                "package": f.package,
                "version": f.installed_version,
                "severity": f.severity,
                "tools": set(),
            },
        )
        item["tools"] |= set(f.tools)
    counts = {"both": 0, "trivy_only": 0, "grype_only": 0}
    differences = []
    for item in seen.values():
        item["tools"] = sorted(item["tools"])
        if len(item["tools"]) > 1:
            counts["both"] += 1
        else:
            counts[f"{item['tools'][0]}_only"] += 1
            differences.append(item)
    return ok({"counts": counts, "differences": differences[:500]})


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: int,
    body: schemas.FindingPatch,
    actor=Depends(security.require("admin", "security", "developer")),
    db: Session = Depends(get_db),
):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404, "finding not found")
    security.project_or_404(db, actor, finding.project_id, write=True)
    until = body.accepted_until
    if body.status == "accepted" or finding.status == "accepted":
        if actor.role == "developer":
            raise HTTPException(403, "only security or admin may manage risk acceptance")
    if body.status == "accepted":
        if not until or not until.tzinfo or not 0 < (until - now()).days + 1 <= 180:
            raise HTTPException(422, "accepted_until must be a future time, at most 180 days ahead")
    # "resolved" is only ever set by a scan that no longer detects the issue.
    finding.status, finding.status_note = body.status, mask(body.note)
    finding.accepted_until = until if body.status == "accepted" else None
    action = "accepted" if body.status == "accepted" else "reopened"
    db.add(FindingEvent(finding_id=finding.id, action=action, actor=actor.name, note=mask(body.note)))
    record(db, actor.name, f"finding.{body.status}", str(finding.id), rule=finding.rule_id)
    db.commit()
    return ok(row(finding))


@router.get("/projects/{project_id}/sboms")
def list_sboms(
    project_id: int, page: Page = Depends(), actor=Depends(security.humans), db: Session = Depends(get_db)
):
    security.project_or_404(db, actor, project_id)
    query = select(Sbom).where(Sbom.project_id == project_id).order_by(Sbom.version.desc())
    return paginate(
        db,
        query,
        page,
        lambda s: (
            row(s, "documents", "components")
            | {"component_count": len(s.components), "formats": sorted(s.documents)}
        ),
    )


def _sbom(db: Session, actor, sbom_id: int) -> Sbom:
    sbom = db.get(Sbom, sbom_id)
    if not sbom:
        raise HTTPException(404, "SBOM not found")
    security.project_or_404(db, actor, sbom.project_id)
    return sbom


@router.get("/sboms/{sbom_id}/components")
def components(
    sbom_id: int,
    q: str = "",
    page: Page = Depends(),
    actor=Depends(security.humans),
    db: Session = Depends(get_db),
):
    sbom = _sbom(db, actor, sbom_id)
    items = [c for c in sbom.components if q.lower() in (c["name"] or "").lower()]
    start = (page.page - 1) * page.size
    # Correlate by exact package name and version with this project's unresolved vulnerabilities.
    known: dict[tuple, dict] = {}
    for f in db.scalars(
        select(Finding).where(
            Finding.project_id == sbom.project_id,
            Finding.category == "vulnerability",
            Finding.status != "resolved",
        )
    ):
        key = ((f.package or "").lower(), f.installed_version)
        known.setdefault(key, {})[f.rule_id] = f.severity
    shown = [
        c
        | {
            "vulnerabilities": [
                {"rule_id": r, "severity": s}
                for r, s in known.get(((c["name"] or "").lower(), c["version"]), {}).items()
            ]
        }
        for c in items[start : start + page.size]
    ]
    return ok(shown, page=page.page, page_size=page.size, total=len(items))


@router.get("/sboms/{sbom_id}/download")
def download(
    sbom_id: int, format: str = "cyclonedx", actor=Depends(security.humans), db: Session = Depends(get_db)
):
    sbom = _sbom(db, actor, sbom_id)
    if format not in sbom.documents:
        raise HTTPException(404, f"this SBOM has no {format} document")
    record(db, actor.name, "sbom.download", str(sbom.id), format=format)
    db.commit()
    return Response(
        sbom.documents[format],
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="sbom-v{sbom.version}.{format}.json"'},
    )


@router.post("/sboms/{sbom_id}/correlate", status_code=201)
def correlate(
    sbom_id: int, actor=Depends(security.require("admin", "security")), db: Session = Depends(get_db)
):
    """Match a stored SBOM against current vulnerability data with Grype."""
    sbom = _sbom(db, actor, sbom_id)
    scan = Scan(
        project_id=sbom.project_id,
        kind="correlation",
        tool="grype",
        target=f"sbom:{sbom.target}"[:300],
        requested_by=actor.name,
        status="running",
        started_at=now(),
    )
    db.add(scan)
    db.flush()
    try:
        with tools.tempfile.TemporaryDirectory() as tmp:
            document = tools.Path(tmp, "sbom.json")
            document.write_text(sbom.documents["cyclonedx"])
            outcome = tools.grype(f"sbom:{document}")
        scans.store_outcome(db, scan, outcome)
    except tools.runner.ToolUnavailable as exc:
        scan.status, scan.error, scan.finished_at = "not_run", str(exc), now()
    except (tools.runner.ToolError, parsers.ReportError) as exc:
        scan.status, scan.error, scan.finished_at = "failed", mask(str(exc))[:1000], now()
    record(db, actor.name, "sbom.correlate", str(sbom.id), status=scan.status)
    db.commit()
    return ok(row(scan))
