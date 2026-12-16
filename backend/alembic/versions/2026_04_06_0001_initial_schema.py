"""initial schema

Revision ID: 0001
Revises:
Create Date: 2026-04-06

All 7 tables from db/models.py:
  agents, events, incidents, incident_events, users, audit_logs, commands
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSONB

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── agents ───────────────────────────────────────────
    op.create_table(
        "agents",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("hostname", sa.String(255), nullable=False, index=True),
        sa.Column("ip_address", sa.String(45), nullable=False),
        sa.Column("os_version", sa.String(255)),
        sa.Column("agent_version", sa.String(50)),
        sa.Column("api_key_hash", sa.String(128), nullable=False),
        sa.Column("status", sa.String(20), server_default="active", index=True),
        sa.Column("last_heartbeat", sa.DateTime),
        sa.Column("first_seen", sa.DateTime),
        sa.Column("tags", JSONB, server_default="{}"),
    )
    op.create_index(
        "ix_agents_status_heartbeat", "agents", ["status", "last_heartbeat"]
    )

    # ── users ────────────────────────────────────────────
    op.create_table(
        "users",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(255), unique=True, nullable=False, index=True),
        sa.Column("password_hash", sa.String(128), nullable=False),
        sa.Column("full_name", sa.String(255)),
        sa.Column("role", sa.String(20), server_default="analyst"),
        sa.Column("is_active", sa.Boolean, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime),
        sa.Column("last_login", sa.DateTime),
    )

    # ── events ───────────────────────────────────────────
    op.create_table(
        "events",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "agent_id",
            UUID(as_uuid=True),
            sa.ForeignKey("agents.id"),
            nullable=False,
            index=True,
        ),
        sa.Column("timestamp", sa.DateTime, nullable=False, index=True),
        sa.Column("received_at", sa.DateTime),
        sa.Column("event_type", sa.String(50), nullable=False, index=True),
        sa.Column("event_id", sa.Integer, index=True),
        sa.Column("severity_score", sa.Float, server_default="0.0"),
        sa.Column("details", JSONB, nullable=False),
    )
    op.create_index("ix_events_type_time", "events", ["event_type", "timestamp"])
    op.create_index("ix_events_agent_time", "events", ["agent_id", "timestamp"])
    op.create_index(
        "ix_events_details_gin", "events", ["details"], postgresql_using="gin"
    )

    # ── incidents ────────────────────────────────────────
    op.create_table(
        "incidents",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "agent_id",
            UUID(as_uuid=True),
            sa.ForeignKey("agents.id"),
            nullable=False,
            index=True,
        ),
        sa.Column("rule_name", sa.String(255), nullable=False, index=True),
        sa.Column("severity", sa.String(20), nullable=False, index=True),
        sa.Column("risk_score", sa.Float, server_default="0.0"),
        sa.Column("status", sa.String(20), server_default="Open", index=True),
        sa.Column("assigned_to", sa.String(255)),
        sa.Column("first_seen", sa.DateTime),
        sa.Column("last_seen", sa.DateTime),
        sa.Column("resolved_at", sa.DateTime),
        sa.Column("event_count", sa.Integer, server_default="1"),
        sa.Column("mitre_tactic", sa.String(100)),
        sa.Column("mitre_technique", sa.String(20)),
        sa.Column("incident_metadata", JSONB, server_default="{}"),
        sa.Column("notes", sa.Text),
    )
    op.create_index(
        "ix_incidents_sev_status", "incidents", ["severity", "status"]
    )
    op.create_index(
        "ix_incidents_agent_rule_time",
        "incidents",
        ["agent_id", "rule_name", "last_seen"],
    )

    # ── incident_events ──────────────────────────────────
    op.create_table(
        "incident_events",
        sa.Column(
            "incident_id",
            UUID(as_uuid=True),
            sa.ForeignKey("incidents.id"),
            primary_key=True,
        ),
        sa.Column(
            "event_id",
            UUID(as_uuid=True),
            sa.ForeignKey("events.id"),
            primary_key=True,
        ),
        sa.Column("created_at", sa.DateTime),
    )

    # ── audit_logs ───────────────────────────────────────
    op.create_table(
        "audit_logs",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("timestamp", sa.DateTime, index=True),
        sa.Column("user_id", sa.String(255)),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(50)),
        sa.Column("resource_id", sa.String(255)),
        sa.Column("details", JSONB, server_default="{}"),
        sa.Column("ip_address", sa.String(45)),
    )

    # ── commands ─────────────────────────────────────────
    op.create_table(
        "commands",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "agent_id",
            UUID(as_uuid=True),
            sa.ForeignKey("agents.id"),
            nullable=False,
            index=True,
        ),
        sa.Column("command_type", sa.String(50), nullable=False),
        sa.Column("parameters", JSONB, nullable=False),
        sa.Column("status", sa.String(20), server_default="pending"),
        sa.Column("created_by", sa.String(255)),
        sa.Column("created_at", sa.DateTime),
        sa.Column("completed_at", sa.DateTime),
        sa.Column("result", JSONB, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_table("commands")
    op.drop_table("audit_logs")
    op.drop_table("incident_events")
    op.drop_table("incidents")
    op.drop_table("events")
    op.drop_table("users")
    op.drop_table("agents")
