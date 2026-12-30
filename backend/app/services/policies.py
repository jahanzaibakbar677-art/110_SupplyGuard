from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Policy
from .gate import DEFAULT_POLICY


def default_policy(db: Session) -> Policy:
    policy = db.scalar(
        select(Policy).where(Policy.name == "baseline").order_by(Policy.version.desc()).limit(1)
    )
    if not policy:
        policy = Policy(
            name="baseline",
            version=1,
            description="Default enforced baseline",
            mode=DEFAULT_POLICY["mode"],
            rules=DEFAULT_POLICY["rules"],
            created_by="system",
        )
        db.add(policy)
        db.flush()
    return policy
