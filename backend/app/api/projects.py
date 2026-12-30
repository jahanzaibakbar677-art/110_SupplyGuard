from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import schemas, security
from ..db import get_db
from ..models import GateRun, Policy, Project, Scan, User
from ..services import paths
from ..services.audit import record
from ..services.policies import default_policy
from .common import Page, ok, paginate, row

router = APIRouter(prefix="/projects")


def serialise(db: Session, project: Project) -> dict:
    gate = db.scalar(
        select(GateRun).where(GateRun.project_id == project.id).order_by(GateRun.id.desc()).limit(1)
    )
    scan = db.scalar(select(Scan).where(Scan.project_id == project.id).order_by(Scan.id.desc()).limit(1))
    policy = db.get(Policy, project.policy_id)
    return row(project, "ci_token_hash") | {
        "has_ci_token": project.ci_token_hash is not None,
        "policy": {"id": policy.id, "name": policy.name, "version": policy.version, "mode": policy.mode},
        "latest_decision": gate.decision if gate else None,
        "last_scan_at": scan.created_at if scan else None,
    }


def _check_owner_and_policy(db: Session, owner: str | None, policy_id: int | None):
    if owner and not db.scalar(select(User.id).where(User.username == owner)):
        raise HTTPException(422, "owner must be an existing user")
    if policy_id and not db.get(Policy, policy_id):
        raise HTTPException(422, "policy does not exist")


@router.get("")
def list_projects(
    q: str = "",
    environment: str = "",
    page: Page = Depends(),
    actor=Depends(security.humans),
    db: Session = Depends(get_db),
):
    query = select(Project).order_by(Project.name)
    if actor.role == "developer":
        query = query.where(Project.owner == actor.name)
    if q:
        query = query.where(
            or_(Project.name.icontains(q, autoescape=True), Project.key.icontains(q, autoescape=True))
        )
    if environment:
        query = query.where(Project.environment == environment)
    return paginate(db, query, page, lambda p: serialise(db, p))


@router.post("", status_code=201)
def create_project(body: schemas.ProjectIn, actor=Depends(security.managers), db: Session = Depends(get_db)):
    if db.scalar(select(Project.id).where(Project.key == body.key)):
        raise HTTPException(409, "project key already exists")
    _check_owner_and_policy(db, body.owner, body.policy_id)
    data = body.model_dump()
    data["policy_id"] = data["policy_id"] or default_policy(db).id
    project = Project(**data)
    db.add(project)
    record(db, actor.name, "project.create", body.key)
    db.commit()
    (paths.get_settings().workspace_root / project.key).mkdir(parents=True, exist_ok=True)
    return ok(serialise(db, project))


@router.get("/{project_id}")
def get_project(project_id: int, actor=Depends(security.humans), db: Session = Depends(get_db)):
    return ok(serialise(db, security.project_or_404(db, actor, project_id)))


@router.patch("/{project_id}")
def update_project(
    project_id: int,
    body: schemas.ProjectPatch,
    actor=Depends(security.require("admin", "security", "developer")),
    db: Session = Depends(get_db),
):
    project = security.project_or_404(db, actor, project_id, write=True)
    changes = body.model_dump(exclude_unset=True)
    # A project owner must not be able to loosen their own gate or re-point provenance checks.
    protected = {"policy_id", "owner", "repository_url", "environment"} & changes.keys()
    if actor.role == "developer" and protected:
        raise HTTPException(403, f"only security or admin may change: {', '.join(sorted(protected))}")
    _check_owner_and_policy(db, changes.get("owner"), changes.get("policy_id"))
    for key, value in changes.items():
        setattr(project, key, value)
    record(db, actor.name, "project.update", project.key, fields=sorted(changes))
    db.commit()
    return ok(serialise(db, project))


@router.post("/{project_id}/ci-token")
def rotate_ci_token(project_id: int, actor=Depends(security.managers), db: Session = Depends(get_db)):
    project = security.project_or_404(db, actor, project_id)
    token, project.ci_token_hash = security.new_ci_token()
    record(db, actor.name, "project.ci_token.rotate", project.key)
    db.commit()
    return ok({"token": token, "note": "Shown once. Only its hash is stored."})
