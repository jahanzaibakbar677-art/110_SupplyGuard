"""Password hashing, JWT sessions, project-scoped CI tokens and role checks."""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import Project, User, now

ROLES = ("admin", "security", "developer", "viewer")
_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))
_bearer = HTTPBearer(auto_error=False)


@dataclass
class Actor:
    name: str
    role: str  # one of ROLES, or "ci"
    project_id: int | None = None  # set for CI tokens


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    return _hasher.hash(password)


def check_password(user: User | None, password: str) -> bool:
    # Always hash, so response time does not reveal whether the account exists.
    try:
        _hasher.verify(user.password_hash if user else _DUMMY_HASH, password)
    except VerificationError:
        return False
    return bool(user and user.active)


def issue_token(user: User) -> str:
    settings = get_settings()
    claims = {"sub": user.username, "exp": now() + timedelta(minutes=settings.token_minutes)}
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")


def new_ci_token() -> tuple[str, str]:
    token = "sgci_" + secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def current_actor(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer), db: Session = Depends(get_db)
) -> Actor:
    denied = HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
    if not credentials:
        raise denied
    token = credentials.credentials
    if token.startswith("sgci_"):
        digest = hashlib.sha256(token.encode()).hexdigest()
        project = db.scalar(select(Project).where(Project.ci_token_hash == digest))
        if not project:
            raise denied
        return Actor(f"ci:{project.key}", "ci", project.id)
    try:
        claims = jwt.decode(
            token, get_settings().jwt_secret, algorithms=["HS256"], options={"require": ["exp", "sub"]}
        )
    except jwt.PyJWTError:
        raise denied from None
    # Role and active flag are read from the database, so revocation is immediate.
    user = db.scalar(select(User).where(User.username == claims["sub"]))
    if not user or not user.active:
        raise denied
    return Actor(user.username, user.role)


def require(*roles: str):
    def dependency(actor: Actor = Depends(current_actor)) -> Actor:
        if actor.role not in roles:
            raise HTTPException(403, "your role does not allow this action")
        return actor

    return dependency


humans = require(*ROLES)
managers = require("admin", "security")


def can_read(actor: Actor, project: Project) -> bool:
    if actor.role in ("admin", "security", "viewer"):
        return True
    if actor.role == "developer":
        return project.owner == actor.name
    return actor.project_id == project.id


def project_or_404(db: Session, actor: Actor, project_id: int, write: bool = False) -> Project:
    project = db.get(Project, project_id)
    # 404 for both cases, so project identifiers cannot be probed.
    if not project or not can_read(actor, project):
        raise HTTPException(404, "project not found")
    if (
        write
        and actor.role not in ("admin", "security", "ci")
        and not (actor.role == "developer" and project.owner == actor.name)
    ):
        raise HTTPException(403, "your role does not allow this action")
    return project
