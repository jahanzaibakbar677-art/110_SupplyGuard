"""Bind results to commits and file digests; keep finding history.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("target_digest", sa.String(71)))
    op.add_column("findings", sa.Column("source", sa.String(8), nullable=False, server_default="server"))
    op.alter_column("findings", "source", server_default=None)
    # Findings last reported by CI keep that origin.
    op.execute(
        "UPDATE findings SET source = 'ci' FROM scans "
        "WHERE scans.id = findings.last_scan_id AND scans.source = 'ci'"
    )
    op.add_column("artifacts", sa.Column("commit", sa.String(64)))
    op.add_column("gate_runs", sa.Column("commit", sa.String(64)))
    op.create_table(
        "finding_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "finding_id", sa.Integer(), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id")),
        sa.Column("action", sa.String(12), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("note", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_finding_events_finding_id", "finding_events", ["finding_id"])


def downgrade() -> None:
    op.drop_table("finding_events")
    op.drop_column("gate_runs", "commit")
    op.drop_column("artifacts", "commit")
    op.drop_column("findings", "source")
    op.drop_column("scans", "target_digest")
