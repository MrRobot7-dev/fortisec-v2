"""add machine_id_hash to agents

Revision ID: 0004
Revises: 0003
Create Date: 2026-05-13

Phase 6 — reimaging / Deep-Freeze persistence fix.

Adds a nullable ``machine_id_hash`` column to ``agents`` so the
registration endpoint can deduplicate against a stable hardware
fingerprint (BIOS UUID + hostname) and return the existing API key
when a lab machine re-registers after a reimage.

Nullable so pre-Phase-6 agents that never report a fingerprint
continue to function unchanged.
"""

from alembic import op
import sqlalchemy as sa


revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "agents",
        sa.Column("machine_id_hash", sa.String(64), nullable=True),
    )
    op.create_index(
        "ix_agents_machine_id_hash",
        "agents",
        ["machine_id_hash"],
    )


def downgrade() -> None:
    op.drop_index("ix_agents_machine_id_hash", table_name="agents")
    op.drop_column("agents", "machine_id_hash")
