from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base

TZ = DateTime(timezone=True)
Json = JSON().with_variant(JSONB, "postgresql")


def now() -> datetime:
    return datetime.now(UTC)


def created() -> Mapped[datetime]:
    return mapped_column(TZ, default=now)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16))  # admin | security | developer | viewer
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = created()


class Policy(Base):
    """An immutable policy version. Editing a policy creates the next version."""

    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("name", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    version: Mapped[int]
    description: Mapped[str] = mapped_column(Text, default="")
    mode: Mapped[str] = mapped_column(String(10))  # advisory | enforced
    rules: Mapped[dict] = mapped_column(Json)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = created()


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(50), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    repository_url: Mapped[str] = mapped_column(String(300))
    provider: Mapped[str] = mapped_column(String(20))
    default_branch: Mapped[str] = mapped_column(String(120), default="main")
    technologies: Mapped[list] = mapped_column(Json, default=list)
    owner: Mapped[str] = mapped_column(String(64))
    environment: Mapped[str] = mapped_column(String(20), default="development")
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id"))
    ci_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = created()


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_queue", "status", "id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # dependencies|secrets|iac|image|sbom
    tool: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(300))
    source: Mapped[str] = mapped_column(String(8), default="server")  # server | ci
    target_digest: Mapped[str | None] = mapped_column(String(71))  # sha256 of a scanned file
    commit: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(12), default="queued")
    attempts: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(Text)
    tool_version: Mapped[str | None] = mapped_column(String(80))
    summary: Mapped[dict] = mapped_column(Json, default=dict)
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = created()
    started_at: Mapped[datetime | None] = mapped_column(TZ)
    finished_at: Mapped[datetime | None] = mapped_column(TZ)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(16))  # vulnerability|secret|iac|container
    scan_kind: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(300))
    rule_id: Mapped[str] = mapped_column(String(160))
    title: Mapped[str] = mapped_column(String(400))
    severity: Mapped[str] = mapped_column(String(8), index=True)
    package: Mapped[str | None] = mapped_column(String(200))
    installed_version: Mapped[str | None] = mapped_column(String(100))
    fixed_version: Mapped[str | None] = mapped_column(String(200))
    location: Mapped[str | None] = mapped_column(String(400))
    line: Mapped[int | None]
    remediation: Mapped[str | None] = mapped_column(Text)
    tools: Mapped[list] = mapped_column(Json, default=list)
    source: Mapped[str] = mapped_column(String(8), default="server")  # who reported it: server | ci
    status: Mapped[str] = mapped_column(String(12), default="open")  # open|accepted|resolved
    status_note: Mapped[str | None] = mapped_column(Text)
    accepted_until: Mapped[datetime | None] = mapped_column(TZ)
    first_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    last_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    first_seen: Mapped[datetime] = created()
    last_seen: Mapped[datetime] = created()


class FindingEvent(Base):
    """History of one finding: detected, resolved, reopened, accepted."""

    __tablename__ = "finding_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id"))
    action: Mapped[str] = mapped_column(String(12))
    actor: Mapped[str] = mapped_column(String(64))
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created()


class Sbom(Base):
    __tablename__ = "sboms"
    __table_args__ = (UniqueConstraint("project_id", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    version: Mapped[int]
    target: Mapped[str] = mapped_column(String(300))
    commit: Mapped[str | None] = mapped_column(String(64))
    artifact_digest: Mapped[str | None] = mapped_column(String(71))
    documents: Mapped[dict] = mapped_column(Json)  # {"cyclonedx": "...", "spdx": "..."}
    sha256: Mapped[str] = mapped_column(String(64))
    components: Mapped[list] = mapped_column(Json)
    dependency_edges: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = created()


class Artifact(Base):
    __tablename__ = "artifacts"
    __table_args__ = (UniqueConstraint("project_id", "digest"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    path: Mapped[str] = mapped_column(String(300))  # relative to the project workspace
    digest: Mapped[str] = mapped_column(String(71))
    commit: Mapped[str | None] = mapped_column(String(64))
    signature_bundle: Mapped[str | None] = mapped_column(Text)
    signed_by: Mapped[str | None] = mapped_column(String(64))
    signed_at: Mapped[datetime | None] = mapped_column(TZ)
    provenance: Mapped[dict | None] = mapped_column(Json)
    provenance_bundle: Mapped[str | None] = mapped_column(Text)
    provenance_origin: Mapped[str | None] = mapped_column(String(20))
    created_at: Mapped[datetime] = created()


class TrustedSigner(Base):
    __tablename__ = "trusted_signers"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    kind: Mapped[str] = mapped_column(String(8))  # key | keyless
    public_key: Mapped[str | None] = mapped_column(Text)
    identity: Mapped[str | None] = mapped_column(String(300))
    issuer: Mapped[str | None] = mapped_column(String(300))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = created()


class Verification(Base):
    __tablename__ = "verifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    artifact_id: Mapped[int] = mapped_column(ForeignKey("artifacts.id"), index=True)
    kind: Mapped[str] = mapped_column(String(12))  # signature | provenance
    status: Mapped[str] = mapped_column(String(12))  # verified | failed | unverified | not_run
    signer: Mapped[str | None] = mapped_column(String(80))
    detail: Mapped[str] = mapped_column(Text)
    claims: Mapped[dict] = mapped_column(Json, default=dict)
    performed_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = created()


class GateRun(Base):
    __tablename__ = "gate_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    artifact_id: Mapped[int | None] = mapped_column(ForeignKey("artifacts.id"))
    policy_id: Mapped[int] = mapped_column(ForeignKey("policies.id"))
    commit: Mapped[str | None] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(16))
    deployment_eligible: Mapped[bool]
    result: Mapped[dict] = mapped_column(Json)
    input: Mapped[dict] = mapped_column(Json)
    triggered_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = created()


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(60))
    subject: Mapped[str] = mapped_column(String(120))
    detail: Mapped[dict] = mapped_column(Json, default=dict)
    created_at: Mapped[datetime] = created()
