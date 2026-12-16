"""add iocs table

Revision ID: 0002
Revises: 0001
Create Date: 2026-04-23

Threat intelligence indicators of compromise.
Single new table, no changes to existing schema.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "iocs",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("ioc_type", sa.String(20), nullable=False),
        sa.Column("value", sa.String(512), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False, server_default="High"),
        sa.Column("source", sa.String(100), server_default="manual"),
        sa.Column("description", sa.Text),
        sa.Column("first_seen", sa.DateTime),
        sa.Column("last_seen", sa.DateTime),
        sa.Column("expires_at", sa.DateTime),
        sa.Column("is_active", sa.Boolean, server_default=sa.true(), nullable=False),
        sa.Column("hit_count", sa.Integer, server_default="0"),
    )

    op.create_index("ix_iocs_ioc_type", "iocs", ["ioc_type"])
    op.create_index("ix_iocs_value", "iocs", ["value"])
    op.create_index("ix_iocs_is_active", "iocs", ["is_active"])
    op.create_index(
        "ix_iocs_type_value_uniq",
        "iocs",
        ["ioc_type", "value"],
        unique=True,
    )
    op.create_index("ix_iocs_active_type", "iocs", ["is_active", "ioc_type"])


def downgrade() -> None:
    op.drop_index("ix_iocs_active_type", table_name="iocs")
    op.drop_index("ix_iocs_type_value_uniq", table_name="iocs")
    op.drop_index("ix_iocs_is_active", table_name="iocs")
    op.drop_index("ix_iocs_value", table_name="iocs")
    op.drop_index("ix_iocs_ioc_type", table_name="iocs")
    op.drop_table("iocs")
