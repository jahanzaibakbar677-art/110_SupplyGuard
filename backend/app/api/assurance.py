from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import schemas, security
from ..cli import markdown
from ..db import get_db
from ..models import Artifact, Finding, GateRun, Policy, Project, Scan, TrustedSigner, Verification, now
from ..scanners import cosign, runner
from ..services import assurance, paths, provenance
from ..services.audit import record
from ..services.policies import default_policy
from .common import Page, ok, paginate, row

router = APIRouter()


@router.get("/policies")
def list_policies(page: Page = Depends(), _=Depends(security.humans), db: Session = Depends(get_db)):
    default_policy(db)
    db.commit()
    return paginate(db, select(Policy).order_by(Policy.name, Policy.version.desc()), page)


@router.post("/policies", status_code=201)
def create_policy(body: schemas.PolicyIn, actor=Depends(security.managers), db: Session = Depends(get_db)):
    """Creates version 1, or the next version of an existing name. Versions never change."""
    version = (
        db.scalar(select(func.coalesce(func.max(Policy.version), 0)).where(Policy.name == body.name)) + 1
    )
    policy = Policy(**body.model_dump(), version=version, created_by=actor.name)
    db.add(policy)
    record(db, actor.name, "policy.create", body.name, version=version, mode=body.mode)
    db.commit()
    return ok(row(policy))


def _artifact(db: Session, actor, artifact_id: int) -> tuple[Project, Artifact]:
    artifact = db.get(Artifact, artifact_id)
    if not artifact:
        raise HTTPException(404, "artifact not found")
    return security.project_or_404(db, actor, artifact.project_id), artifact


def _artifact_view(db: Session, artifact: Artifact) -> dict:
    history = db.scalars(
        select(Verification)
        .where(Verification.artifact_id == artifact.id)
        .order_by(Verification.id.desc())
        .limit(20)
    )
    return row(artifact, "signature_bundle", "provenance_bundle") | {
        "has_signature": bool(artifact.signature_bundle),
        "has_attestation": bool(artifact.provenance_bundle),
        "verifications": [row(v) for v in history],
    }


@router.get("/projects/{project_id}/artifacts")
def list_artifacts(
    project_id: int, page: Page = Depends(), actor=Depends(security.humans), db: Session = Depends(get_db)
):
    security.project_or_404(db, actor, project_id)
    query = select(Artifact).where(Artifact.project_id == project_id).order_by(Artifact.id.desc())
    return paginate(db, query, page, lambda a: _artifact_view(db, a))


@router.post("/projects/{project_id}/artifacts", status_code=201)
def register_artifact(
    project_id: int,
    body: schemas.ArtifactIn,
    actor=Depends(security.require("admin", "security", "developer")),
    db: Session = Depends(get_db),
):
    project = security.project_or_404(db, actor, project_id, write=True)
    try:
        path = paths.resolve(project.key, body.path)
        if not path.is_file():
            raise paths.PathError("artifact must be a file")
        digest = paths.sha256_file(path)
    except paths.PathError as exc:
        raise HTTPException(422, str(exc)) from None
    if db.scalar(select(Artifact.id).where(Artifact.project_id == project.id, Artifact.digest == digest)):
        raise HTTPException(409, "an artifact with this digest is already registered")
    artifact = Artifact(
        project_id=project.id, name=body.name, path=body.path, digest=digest, commit=body.commit
    )
    db.add(artifact)
    record(db, actor.name, "artifact.register", project.key, digest=digest)
    db.commit()
    return ok(_artifact_view(db, artifact))


@router.post("/artifacts/{artifact_id}/sign")
def sign(artifact_id: int, actor=Depends(security.managers), db: Session = Depends(get_db)):
    project, artifact = _artifact(db, actor, artifact_id)
    try:
        artifact.signature_bundle = cosign.sign(assurance._current_file(project, artifact))
    except runner.ToolUnavailable as exc:
        raise HTTPException(503, str(exc)) from None
    except (runner.ToolError, paths.PathError) as exc:
        raise HTTPException(422, str(exc)) from None
    artifact.signed_by, artifact.signed_at = actor.name, now()
    record(db, actor.name, "artifact.sign", project.key, digest=artifact.digest)
    db.commit()
    return ok(_artifact_view(db, artifact))


@router.put("/artifacts/{artifact_id}/signature")
def attach_signature(
    artifact_id: int,
    body: schemas.BundleIn,
    actor=Depends(security.require("admin", "security", "ci")),
    db: Session = Depends(get_db),
):
    """Attaching a bundle proves nothing until verification succeeds."""
    project, artifact = _artifact(db, actor, artifact_id)
    artifact.signature_bundle, artifact.signed_by, artifact.signed_at = body.bundle, actor.name, now()
    record(db, actor.name, "artifact.signature.attach", project.key, digest=artifact.digest)
    db.commit()
    return ok(_artifact_view(db, artifact))


@router.post("/artifacts/{artifact_id}/provenance")
def generate_provenance(
    artifact_id: int,
    body: schemas.ProvenanceIn,
    actor=Depends(security.managers),
    db: Session = Depends(get_db),
):
    """Demonstration provenance made by this platform. It does not prove how the file was built."""
    project, artifact = _artifact(db, actor, artifact_id)
    predicate = provenance.predicate(
        builder_id=provenance.LOCAL_BUILDER,
        repository=project.repository_url,
        commit=body.commit,
        workflow=body.workflow,
        invocation=f"artifact-{artifact.id}",
    )
    artifact.provenance, artifact.provenance_bundle = predicate, None
    artifact.provenance_origin = "demonstration"
    if body.sign:
        try:
            artifact.provenance_bundle = cosign.attest(assurance._current_file(project, artifact), predicate)
        except runner.ToolUnavailable as exc:
            raise HTTPException(503, str(exc)) from None
        except (runner.ToolError, paths.PathError) as exc:
            raise HTTPException(422, str(exc)) from None
    record(db, actor.name, "artifact.provenance.generate", project.key, signed=body.sign)
    db.commit()
    return ok(_artifact_view(db, artifact))


@router.put("/artifacts/{artifact_id}/attestation")
def attach_attestation(
    artifact_id: int,
    body: schemas.BundleIn,
    actor=Depends(security.require("admin", "security", "ci")),
    db: Session = Depends(get_db),
):
    project, artifact = _artifact(db, actor, artifact_id)
    try:
        artifact.provenance = cosign.statement(body.bundle)["predicate"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, "not a DSSE attestation bundle") from None
    artifact.provenance_bundle, artifact.provenance_origin = body.bundle, "external"
    record(db, actor.name, "artifact.attestation.attach", project.key, digest=artifact.digest)
    db.commit()
    return ok(_artifact_view(db, artifact))


@router.post("/artifacts/{artifact_id}/verify")
def verify(
    artifact_id: int,
    actor=Depends(security.require("admin", "security", "developer")),
    db: Session = Depends(get_db),
):
    project, artifact = _artifact(db, actor, artifact_id)
    builders = db.get(Policy, project.policy_id).rules.get("trusted_builders") or []
    for kind in ("signature", "provenance"):
        assurance.verify(db, project, artifact, kind, actor.name, builders)
    record(db, actor.name, "artifact.verify", project.key, digest=artifact.digest)
    db.commit()
    return ok(_artifact_view(db, artifact))


@router.get("/projects/{project_id}/signers")
def list_signers(project_id: int, actor=Depends(security.humans), db: Session = Depends(get_db)):
    security.project_or_404(db, actor, project_id)
    return ok(
        [row(s) for s in db.scalars(select(TrustedSigner).where(TrustedSigner.project_id == project_id))]
    )


@router.post("/projects/{project_id}/signers", status_code=201)
def add_signer(
    project_id: int, body: schemas.SignerIn, actor=Depends(security.managers), db: Session = Depends(get_db)
):
    project = security.project_or_404(db, actor, project_id)
    signer = TrustedSigner(project_id=project.id, created_by=actor.name, **body.model_dump())
    db.add(signer)
    record(db, actor.name, "signer.add", project.key, signer=body.name)
    db.commit()
    return ok(row(signer))


@router.delete("/signers/{signer_id}")
def remove_signer(signer_id: int, actor=Depends(security.managers), db: Session = Depends(get_db)):
    signer = db.get(TrustedSigner, signer_id)
    if not signer:
        raise HTTPException(404, "signer not found")
    record(db, actor.name, "signer.remove", str(signer.project_id), signer=signer.name)
    db.delete(signer)
    db.commit()
    return ok({"removed": signer_id})


@router.post("/projects/{project_id}/gate", status_code=201)
def evaluate_gate(
    project_id: int,
    body: schemas.GateIn,
    actor=Depends(security.require("admin", "security", "developer", "ci")),
    db: Session = Depends(get_db),
):
    project = security.project_or_404(db, actor, project_id, write=True)
    artifact = None
    if body.artifact_id:
        artifact = db.get(Artifact, body.artifact_id)
        if not artifact or artifact.project_id != project.id:
            raise HTTPException(422, "artifact does not belong to this project")
    run = assurance.run_gate(db, project, artifact, actor.name, body.commit)
    record(db, actor.name, "gate.evaluate", project.key, decision=run.decision)
    db.commit()
    return ok(row(run))


@router.get("/gates")
def list_gates(
    project_id: int | None = None,
    decision: str = "",
    page: Page = Depends(),
    actor=Depends(security.humans),
    db: Session = Depends(get_db),
):
    query = select(GateRun).join(Project).order_by(GateRun.id.desc())
    if actor.role == "developer":
        query = query.where(Project.owner == actor.name)
    if project_id:
        query = query.where(GateRun.project_id == project_id)
    if decision:
        query = query.where(GateRun.decision == decision)
    return paginate(db, query, page)


def _gate(db: Session, actor, gate_id: int) -> tuple[Project, GateRun]:
    run = db.get(GateRun, gate_id)
    if not run:
        raise HTTPException(404, "gate run not found")
    return security.project_or_404(db, actor, run.project_id), run


@router.get("/gates/{gate_id}")
def get_gate(gate_id: int, actor=Depends(security.humans), db: Session = Depends(get_db)):
    return ok(row(_gate(db, actor, gate_id)[1]))


@router.get("/gates/{gate_id}/report")
def gate_report(gate_id: int, actor=Depends(security.humans), db: Session = Depends(get_db)):
    """A Markdown record of one stored decision."""
    project, run = _gate(db, actor, gate_id)
    artifact = db.get(Artifact, run.artifact_id) if run.artifact_id else None
    policy = db.get(Policy, run.policy_id)
    header = [
        f"# {project.name}: gate run {run.id}",
        "",
        f"- Evaluated: {run.created_at.isoformat()} by {run.triggered_by}",
        f"- Policy: {policy.name} v{policy.version} ({policy.mode})",
        f"- Commit: {run.commit or 'not specified'}",
        f"- Artifact: {f'{artifact.name} {artifact.digest}' if artifact else 'none'}",
        f"- Deployment eligible: {'yes' if run.deployment_eligible else 'no'}",
        "",
    ]
    return Response(
        "\n".join(header) + "\n" + markdown(run.result),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="gate-{run.id}.md"'},
    )


@router.get("/reports/overview")
def overview(actor=Depends(security.humans), db: Session = Depends(get_db)):
    projects = select(Project.id)
    if actor.role == "developer":
        projects = projects.where(Project.owner == actor.name)
    ids = list(db.scalars(projects))
    counts: dict[str, dict[str, int]] = {}
    for category, level, total in db.execute(
        select(Finding.category, Finding.severity, func.count())
        .where(Finding.project_id.in_(ids), Finding.status == "open")
        .group_by(Finding.category, Finding.severity)
    ):
        counts.setdefault(category, {})[level] = total
    latest = select(func.max(GateRun.id)).where(GateRun.project_id.in_(ids)).group_by(GateRun.project_id)
    decisions = dict(
        db.execute(
            select(GateRun.decision, func.count()).where(GateRun.id.in_(latest)).group_by(GateRun.decision)
        ).all()
    )
    decisions["NOT_EVALUATED"] = len(ids) - sum(decisions.values())
    scan_states = dict(
        db.execute(
            select(Scan.status, func.count()).where(Scan.project_id.in_(ids)).group_by(Scan.status)
        ).all()
    )
    return ok({"projects": len(ids), "open_findings": counts, "decisions": decisions, "scans": scan_states})
