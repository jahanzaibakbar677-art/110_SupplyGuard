from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import schemas, security
from ..db import get_db
from ..models import AuditEvent, User, now
from ..services.audit import record
from .common import Page, ok, paginate, row

router = APIRouter()
WINDOW, LIMIT = 300, 5


def _recent_failures(db: Session, username: str, client: str) -> int:
    """Counted from the audit log, so the limit holds across processes and restarts."""
    since = now() - timedelta(seconds=WINDOW)
    query = select(AuditEvent).where(
        AuditEvent.action.in_(("login", "login.failed")),
        AuditEvent.subject == username,
        AuditEvent.created_at > since,
    )
    count = 0
    for event in db.scalars(query.order_by(AuditEvent.id)):
        if event.detail.get("client") == client:
            count = count + 1 if event.action == "login.failed" else 0
    return count


@router.post("/auth/login")
def login(body: schemas.Login, request: Request, db: Session = Depends(get_db)):
    client = request.client.host if request.client else "?"
    if _recent_failures(db, body.username, client) >= LIMIT:
        raise HTTPException(429, "too many failed attempts; try again later")
    user = db.scalar(select(User).where(User.username == body.username))
    if not security.check_password(user, body.password):
        record(db, "anonymous", "login.failed", body.username, client=client)
        db.commit()
        raise HTTPException(401, "invalid username or password")
    record(db, user.username, "login", user.username, client=client)
    db.commit()
    return ok({"token": security.issue_token(user), "username": user.username, "role": user.role})


@router.get("/auth/me")
def me(actor: security.Actor = Depends(security.humans)):
    return ok({"username": actor.name, "role": actor.role})


@router.post("/users", status_code=201)
def create_user(
    body: schemas.UserIn, actor=Depends(security.require("admin")), db: Session = Depends(get_db)
):
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "username already exists")
    user = User(username=body.username, role=body.role, password_hash=security.hash_password(body.password))
    db.add(user)
    record(db, actor.name, "user.create", body.username, role=body.role)
    db.commit()
    return ok(row(user, "password_hash"))


@router.get("/users")
def list_users(page: Page = Depends(), _=Depends(security.require("admin")), db: Session = Depends(get_db)):
    return paginate(db, select(User).order_by(User.username), page, lambda u: row(u, "password_hash"))


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    body: schemas.UserPatch,
    actor=Depends(security.require("admin")),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "user not found")
    if user.username == actor.name:
        raise HTTPException(422, "you cannot change your own role or status")
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(user, key, value)
    record(db, actor.name, "user.update", user.username, **changes)
    db.commit()
    return ok(row(user, "password_hash"))


@router.get("/audit")
def audit_log(page: Page = Depends(), _=Depends(security.managers), db: Session = Depends(get_db)):
    return paginate(db, select(AuditEvent).order_by(AuditEvent.id.desc()), page)
