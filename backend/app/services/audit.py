import logging

from sqlalchemy.orm import Session

from ..models import AuditEvent

log = logging.getLogger("supplyguard.audit")


def record(db: Session, actor: str, action: str, subject: str, **detail) -> None:
    """Adds the event to the caller's transaction, so action and audit commit together."""
    db.add(AuditEvent(actor=actor, action=action, subject=subject, detail=detail))
    log.info("audit", extra={"fields": {"actor": actor, "action": action, "subject": subject}})
