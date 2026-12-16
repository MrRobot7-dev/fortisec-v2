"""add suppressions table

Revision ID: 0005
Revises: 0004
Create Date: 2026-05-13

Phase 7 — analyst-managed suppression / allowlist system. Drives the
tuning-week workflow: false positives observed in baseline are
converted into Suppression rows so the same benign activity stops
producing incidents on subsequent occurrences.

Note: suppressions do NOT delete events — they only prevent incident
creation. The raw event remains queryable for forensic timelines.
"""

from alembic import op
import sqlalchemy as sa


revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "suppressions",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_name", sa.String(255), nullable=True),
        sa.Column("match_field", sa.String(50), nullable=False),
        sa.Column("match_operator", sa.String(20), nullable=False, server_default="eq"),
        sa.Column("match_value", sa.String(1024), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("hit_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_hit_at", sa.DateTime(), nullable=True),
    )
    op.create_index(
        "ix_suppressions_rule_name", "suppressions", ["rule_name"]
    )
    op.create_index(
        "ix_suppressions_is_active", "suppressions", ["is_active"]
    )
    op.create_index(
        "ix_suppressions_active_rule",
        "suppressions",
        ["is_active", "rule_name"],
    )


def downgrade() -> None:
    op.drop_index("ix_suppressions_active_rule", table_name="suppressions")
    op.drop_index("ix_suppressions_is_active", table_name="suppressions")
    op.drop_index("ix_suppressions_rule_name", table_name="suppressions")
    op.drop_table("suppressions")
