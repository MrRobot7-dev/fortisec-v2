"""Agent registration and response schemas."""

from pydantic import BaseModel, ConfigDict
from datetime import datetime
from uuid import UUID


class AgentRegister(BaseModel):
    """What the agent sends during registration.

    Phase 6 — ``machine_id_hash`` is a stable hardware fingerprint
    (SHA-256 of hostname + BIOS UUID) sent by the agent so the backend
    can deduplicate after Deep-Freeze reimages. Optional for backward
    compatibility with older agents."""
    hostname: str
    ip_address: str
    os_version: str
    agent_version: str | None = None
    machine_id_hash: str | None = None


class AgentRegisterResponse(BaseModel):
    """Returned once at registration — contains the raw API key.

    ``is_new`` tells the agent whether this was a fresh registration
    or a deduplicated rebind (post-reimage). When ``False`` the agent
    should overwrite its existing ``agent.yaml`` with the returned key
    but otherwise treat itself as a continuation of the same identity.
    """
    agent_id: UUID
    api_key: str  # Raw key, shown ONCE, never stored
    is_new: bool = True


class AgentKeyRotation(BaseModel):
    """Returned by the rotate-key endpoint — same shape as registration
    but always for an existing agent."""
    agent_id: UUID
    api_key: str  # Raw key, shown ONCE, never stored


class AgentResponse(BaseModel):
    """Agent data returned by list/detail endpoints."""
    id: UUID
    hostname: str
    ip_address: str
    os_version: str
    agent_version: str | None
    status: str
    last_heartbeat: datetime | None
    first_seen: datetime
    tags: dict | None

    model_config = ConfigDict(from_attributes=True)


class TimelineEvent(BaseModel):
    """Single event in an agent's timeline, with incident linkage."""
    id: UUID
    timestamp: datetime
    event_type: str
    event_id: int | None
    severity_score: float
    details: dict
    # None if this event didn't trigger any detection
    incident_id: UUID | None = None
    incident_severity: str | None = None
    incident_rule: str | None = None


class AgentTimeline(BaseModel):
    """Paginated timeline of all events for an agent."""
    agent: AgentResponse
    events: list[TimelineEvent]
    total: int
    page: int
    limit: int


class HeartbeatRequest(BaseModel):
    """Lightweight liveness signal sent periodically by the agent."""
    buffer_depth: int = 0          # current ring buffer occupancy
    dropped_events: int = 0         # total events dropped due to overflow
    uptime_seconds: int = 0


class HeartbeatResponse(BaseModel):
    status: str
    server_time: datetime