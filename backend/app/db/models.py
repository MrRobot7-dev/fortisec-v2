"""
FortiSec v2 — Database models.

7 tables:
  1. agents          — registered endpoint agents
  2. events          — all telemetry events from agents
  3. incidents       — grouped detections with lifecycle
  4. incident_events — links incidents to their triggering events
  5. users           — SOC analyst accounts (RBAC)
  6. audit_logs      — immutable trail of every action
  7. commands        — response actions sent to agents (Phase 3)

Key differences from PoC:
  - UUID primary keys (not auto-increment integers)
  - JSONB columns with GIN indexes (not plain JSON)
  - Proper foreign keys and relationship declarations
  - Dedicated incident_events link table (was missing entirely)
  - Agent has api_key_hash, last_heartbeat, status fields
  - Incident has risk_score, mitre fields, assigned_to, notes
"""

import uuid
import datetime
from sqlalchemy import (
    Column, String, Integer, Float, DateTime, Text, Boolean,
    ForeignKey, Index,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship
from app.db.database import Base


# ══════════════════════════════════════════════════════════════
# 1. AGENTS — registered endpoint agents
# ══════════════════════════════════════════════════════════════

class Agent(Base):
    __tablename__ = "agents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname = Column(String(255), nullable=False, index=True)
    ip_address = Column(String(45), nullable=False)
    os_version = Column(String(255))
    agent_version = Column(String(50))

    # Auth — stores SHA-256 hash, never the raw key
    api_key_hash = Column(String(128), nullable=False)

    # Reimaging fix (Phase 6) — deterministic agent identity.
    # SHA-256(hostname + BIOS UUID + optional org salt), populated by the
    # agent during /agents/register. When a reimaged Deep-Freeze lab
    # machine re-registers, the same hash returns the same agent row.
    # Nullable for backward compatibility with pre-Phase-6 agents.
    machine_id_hash = Column(String(64), nullable=True, index=True)

    # Status tracking — the PoC had no heartbeat at all
    status = Column(String(20), default="active", index=True)
    last_heartbeat = Column(DateTime, default=datetime.datetime.utcnow)
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)

    # Flexible metadata — department, environment, tags
    tags = Column(JSONB, default=dict)

    # Relationships
    events = relationship("Event", back_populates="agent", lazy="dynamic")

    __table_args__ = (
        Index("ix_agents_status_heartbeat", "status", "last_heartbeat"),
        Index("ix_agents_machine_id_hash", "machine_id_hash"),
    )

    def __repr__(self):
        return f"<Agent {self.hostname} ({self.status})>"


# ══════════════════════════════════════════════════════════════
# 2. EVENTS — all telemetry from agents
# ══════════════════════════════════════════════════════════════

class Event(Base):
    __tablename__ = "events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Which agent sent this
    agent_id = Column(
        UUID(as_uuid=True),
        ForeignKey("agents.id"),
        nullable=False,
        index=True,
    )

    # When it happened on the endpoint vs when we received it
    timestamp = Column(DateTime, nullable=False, index=True)
    received_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Event classification
    event_type = Column(String(50), nullable=False, index=True)
    event_id = Column(Integer, index=True)  # Windows Event ID (4688, 4625, etc.)

    # Risk score assigned by detection engine (0-100)
    severity_score = Column(Float, default=0.0)

    # Full event payload — JSONB allows indexed queries into the JSON
    details = Column(JSONB, nullable=False)

    # Relationships
    agent = relationship("Agent", back_populates="events")

    __table_args__ = (
        # Composite indexes for common query patterns
        Index("ix_events_type_time", "event_type", "timestamp"),
        Index("ix_events_agent_time", "agent_id", "timestamp"),
        # GIN index on JSONB — makes queries like
        # details->>'event_id' = '4688' fast
        Index("ix_events_details_gin", "details", postgresql_using="gin"),
    )

    def __repr__(self):
        return f"<Event {self.event_type} id={self.event_id}>"


# ══════════════════════════════════════════════════════════════
# 3. INCIDENTS — grouped detections with lifecycle
# ══════════════════════════════════════════════════════════════

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Which agent triggered this
    agent_id = Column(
        UUID(as_uuid=True),
        ForeignKey("agents.id"),
        nullable=False,
        index=True,
    )

    # Detection info
    rule_name = Column(String(255), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    risk_score = Column(Float, default=0.0)

    # Lifecycle — the PoC only had Open/Investigating/Resolved
    # Added FalsePositive for tuning, assigned_to for teamwork
    status = Column(String(20), default="Open", index=True)
    assigned_to = Column(String(255), nullable=True)

    # Timestamps
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)

    # Grouping
    event_count = Column(Integer, default=1)

    # MITRE ATT&CK mapping — the PoC had this as a Python dict,
    # now it's proper columns that can be queried and indexed
    mitre_tactic = Column(String(100), nullable=True)
    mitre_technique = Column(String(20), nullable=True)

    # Rule-specific context (command line, username, etc.)
    # Named incident_metadata because 'metadata' is reserved by SQLAlchemy
    incident_metadata = Column(JSONB, default=dict)

    # Analyst notes — appended during investigation
    notes = Column(Text, nullable=True)

    __table_args__ = (
        Index("ix_incidents_sev_status", "severity", "status"),
        Index("ix_incidents_agent_rule_time", "agent_id", "rule_name", "last_seen"),
    )

    def __repr__(self):
        return f"<Incident {self.rule_name} [{self.severity}] ({self.status})>"


# ══════════════════════════════════════════════════════════════
# 4. INCIDENT_EVENTS — links incidents to triggering events
#
# This table solves the biggest investigation gap in the PoC:
# "which events caused this incident?"
# Without it, you can see that an incident exists but can't
# trace back to the actual telemetry that triggered it.
# ══════════════════════════════════════════════════════════════

class IncidentEvent(Base):
    __tablename__ = "incident_events"

    incident_id = Column(
        UUID(as_uuid=True),
        ForeignKey("incidents.id"),
        primary_key=True,
    )
    event_id = Column(
        UUID(as_uuid=True),
        ForeignKey("events.id"),
        primary_key=True,
    )
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


# ══════════════════════════════════════════════════════════════
# 5. USERS — SOC analyst accounts for dashboard access
# ══════════════════════════════════════════════════════════════

class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(128), nullable=False)
    full_name = Column(String(255))

    # RBAC: admin | analyst | viewer
    role = Column(String(20), default="analyst")

    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    last_login = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<User {self.email} ({self.role})>"


# ══════════════════════════════════════════════════════════════
# 6. AUDIT_LOGS — immutable trail of every action
#
# Every incident status change, agent registration, login,
# and configuration change is recorded here.
# This is non-negotiable for any security tool.
# ══════════════════════════════════════════════════════════════

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow, index=True)

    # Who performed the action (null for system actions)
    user_id = Column(String(255), nullable=True)

    # What happened
    action = Column(String(100), nullable=False)

    # What was affected
    resource_type = Column(String(50))
    resource_id = Column(String(255))

    # Additional context
    details = Column(JSONB, default=dict)
    ip_address = Column(String(45))


# ══════════════════════════════════════════════════════════════
# 7. COMMANDS — response actions sent to agents (Phase 3)
#
# Created now so the table exists from the start.
# The command channel implementation comes in Phase 3,
# but the schema is stable and won't change.
# ══════════════════════════════════════════════════════════════

class Command(Base):
    __tablename__ = "commands"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Target agent
    agent_id = Column(
        UUID(as_uuid=True),
        ForeignKey("agents.id"),
        nullable=False,
        index=True,
    )

    # What to do
    command_type = Column(String(50), nullable=False)
    parameters = Column(JSONB, nullable=False)

    # Lifecycle
    status = Column(String(20), default="pending")
    created_by = Column(String(255))
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    result = Column(JSONB, default=dict)


# ══════════════════════════════════════════════════════════════
# 8. IOCs — threat intelligence indicators of compromise
#
# Stores known-bad indicators that detection rules check every
# event against. Hash, IP, and domain are the three supported
# types. Source attribution lets analysts trust/distrust feeds.
# ══════════════════════════════════════════════════════════════

class IOC(Base):
    __tablename__ = "iocs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Type: 'sha256' | 'md5' | 'ip' | 'domain'
    ioc_type = Column(String(20), nullable=False, index=True)

    # The actual indicator value (hash, IP, or domain)
    # Stored lowercase for case-insensitive matching
    value = Column(String(512), nullable=False, index=True)

    # Severity to apply when this IOC matches an event
    severity = Column(String(20), default="High", nullable=False)

    # Where it came from — manual upload, MISP, AlienVault OTX, etc.
    source = Column(String(100), default="manual")

    # Free-form analyst description
    description = Column(Text, nullable=True)

    # Lifecycle
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True, index=True)

    # Hit counter — incremented every time an event matches
    hit_count = Column(Integer, default=0)

    __table_args__ = (
        # Enforce unique (type, value) — no duplicate IOCs
        Index("ix_iocs_type_value_uniq", "ioc_type", "value", unique=True),
        # Common query: "give me all active IOCs of type X"
        Index("ix_iocs_active_type", "is_active", "ioc_type"),
    )

    def __repr__(self):
        return f"<IOC {self.ioc_type}={self.value[:32]}>"


# ══════════════════════════════════════════════════════════════
# 9. ATTACK_CHAINS — multi-incident attack chains (Phase 4)
#
# Each row represents an analyst-actionable kill-chain: a set of
# two or more incidents on the same agent that, together, describe
# a recognisable attack pattern (e.g. "brute force → successful
# logon" or a full multi-tactic campaign).
#
# Chains do NOT replace incidents — they group them. Existing
# incident workflow is unchanged; chains are an additional layer.
# ══════════════════════════════════════════════════════════════

class AttackChain(Base):
    __tablename__ = "attack_chains"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Which agent the chain occurred on
    agent_id = Column(
        UUID(as_uuid=True),
        ForeignKey("agents.id"),
        nullable=False,
        index=True,
    )

    # The correlation rule that produced this chain
    rule_name = Column(String(255), nullable=False, index=True)

    # Human-readable chain name shown in the UI
    chain_name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)

    # Severity = max severity across the constituent incidents
    severity = Column(String(20), nullable=False, index=True)
    risk_score = Column(Float, default=95.0)

    # Lifecycle (same vocabulary as incidents)
    status = Column(String(20), default="Open", index=True)
    assigned_to = Column(String(255), nullable=True)

    # Timestamps
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)

    # MITRE tactics and techniques covered by the constituent
    # incidents — JSONB arrays of strings.
    mitre_tactics = Column(JSONB, default=list)
    mitre_techniques = Column(JSONB, default=list)

    # Free-form context produced by the correlation rule
    # (e.g. "matched_window_minutes", trigger summary, IDs)
    chain_metadata = Column(JSONB, default=dict)

    # Analyst notes — appended during triage
    notes = Column(Text, nullable=True)

    __table_args__ = (
        Index("ix_chains_sev_status", "severity", "status"),
        Index("ix_chains_agent_rule_time", "agent_id", "rule_name", "last_seen"),
    )

    def __repr__(self):
        return f"<AttackChain {self.chain_name} [{self.severity}] ({self.status})>"


# ══════════════════════════════════════════════════════════════
# 10. ATTACK_CHAIN_INCIDENTS — links chains to their incidents
# ══════════════════════════════════════════════════════════════

class AttackChainIncident(Base):
    __tablename__ = "attack_chain_incidents"

    chain_id = Column(
        UUID(as_uuid=True),
        ForeignKey("attack_chains.id"),
        primary_key=True,
    )
    incident_id = Column(
        UUID(as_uuid=True),
        ForeignKey("incidents.id"),
        primary_key=True,
    )
    # Role lets correlation rules attribute meaning (e.g. "trigger",
    # "precursor", "consequence", "primary"). Optional — most rules
    # will leave this null.
    role = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


# ══════════════════════════════════════════════════════════════
# 11. SUPPRESSIONS — analyst-managed allowlist (Phase 7)
#
# Suppresses an incident *before* it is created when a detection
# result matches the (rule_name, match_field, match_operator,
# match_value) tuple. The point is the tuning week: false positives
# observed during baseline are converted to suppressions so the same
# benign activity does not page anyone again.
#
# Suppressions never delete events — only the incident record is
# skipped. The matched event still lives in the events table and
# raw telemetry remains queryable for forensic timelines.
# ══════════════════════════════════════════════════════════════

class Suppression(Base):
    __tablename__ = "suppressions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # The detection rule this suppression targets. Null = applies to
    # every rule (rare — usually scope by rule_name).
    rule_name = Column(String(255), nullable=True, index=True)

    # What incident field to inspect on a candidate incident:
    #   "hostname"          → Agent.hostname
    #   "agent_id"          → Incident.agent_id (UUID string)
    #   "username"          → metadata.username / details.user
    #   "process_name"      → metadata.process_name / details.process_name
    #   "command_line"      → metadata.command_line / details.command_line
    #   "parent_process"    → metadata.parent_process_name
    match_field = Column(String(50), nullable=False)

    # eq | contains | regex
    match_operator = Column(String(20), nullable=False, default="eq")
    match_value = Column(String(1024), nullable=False)

    # Lifecycle
    is_active = Column(Boolean, default=True, index=True)
    expires_at = Column(DateTime, nullable=True)
    created_by = Column(String(255), nullable=True)
    reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Operational counter — incremented every time this suppression
    # silently swallows a candidate incident. Lets analysts see which
    # suppressions are load-bearing vs. dead weight.
    hit_count = Column(Integer, default=0)
    last_hit_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("ix_suppressions_active_rule", "is_active", "rule_name"),
    )

    def __repr__(self):
        return (
            f"<Suppression rule={self.rule_name} "
            f"{self.match_field}{self.match_operator}{self.match_value[:32]}>"
        )