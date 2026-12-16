"""add attack_chains + attack_chain_incidents tables

Revision ID: 0003
Revises: 0002
Create Date: 2026-05-13

Phase 4 — Correlation Engine.

Two new tables. No changes to existing schema.

  attack_chains            — one row per correlated kill-chain
  attack_chain_incidents   — join table linking a chain to its
                              constituent incidents
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSONB

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "attack_chains",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "agent_id",
            UUID(as_uuid=True),
            sa.ForeignKey("agents.id"),
            nullable=False,
        ),
        sa.Column("rule_name", sa.String(255), nullable=False),
        sa.Column("chain_name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("risk_score", sa.Float, server_default="95.0"),
        sa.Column("status", sa.String(20), server_default="Open"),
        sa.Column("assigned_to", sa.String(255)),
        sa.Column("first_seen", sa.DateTime),
        sa.Column("last_seen", sa.DateTime),
        sa.Column("resolved_at", sa.DateTime),
        sa.Column("mitre_tactics", JSONB, server_default="[]"),
        sa.Column("mitre_techniques", JSONB, server_default="[]"),
        sa.Column("chain_metadata", JSONB, server_default="{}"),
        sa.Column("notes", sa.Text),
    )

    op.create_index("ix_attack_chains_agent_id", "attack_chains", ["agent_id"])
    op.create_index("ix_attack_chains_rule_name", "attack_chains", ["rule_name"])
    op.create_index("ix_attack_chains_severity", "attack_chains", ["severity"])
    op.create_index("ix_attack_chains_status", "attack_chains", ["status"])
    op.create_index("ix_chains_sev_status", "attack_chains", ["severity", "status"])
    op.create_index(
        "ix_chains_agent_rule_time",
        "attack_chains",
        ["agent_id", "rule_name", "last_seen"],
    )

    op.create_table(
        "attack_chain_incidents",
        sa.Column(
            "chain_id",
            UUID(as_uuid=True),
            sa.ForeignKey("attack_chains.id"),
            primary_key=True,
        ),
        sa.Column(
            "incident_id",
            UUID(as_uuid=True),
            sa.ForeignKey("incidents.id"),
            primary_key=True,
        ),
        sa.Column("role", sa.String(50)),
        sa.Column("created_at", sa.DateTime),
    )


def downgrade() -> None:
    op.drop_table("attack_chain_incidents")
    op.drop_index("ix_chains_agent_rule_time", table_name="attack_chains")
    op.drop_index("ix_chains_sev_status", table_name="attack_chains")
    op.drop_index("ix_attack_chains_status", table_name="attack_chains")
    op.drop_index("ix_attack_chains_severity", table_name="attack_chains")
    op.drop_index("ix_attack_chains_rule_name", table_name="attack_chains")
    op.drop_index("ix_attack_chains_agent_id", table_name="attack_chains")
    op.drop_table("attack_chains")
