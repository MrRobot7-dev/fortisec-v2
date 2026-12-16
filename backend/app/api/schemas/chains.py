"""AttackChain (correlation engine) schemas."""

from pydantic import BaseModel, ConfigDict
from datetime import datetime
from uuid import UUID

from app.api.schemas.incidents import IncidentResponse


class AttackChainResponse(BaseModel):
    """AttackChain row as returned by list/detail endpoints."""
    id: UUID
    agent_id: UUID
    rule_name: str
    chain_name: str
    description: str | None
    severity: str
    risk_score: float
    status: str
    assigned_to: str | None
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None
    mitre_tactics: list[str] | None
    mitre_techniques: list[str] | None
    chain_metadata: dict | None
    notes: str | None
    # Populated by the list endpoint only — counts of linked incidents.
    incident_count: int | None = None

    model_config = ConfigDict(from_attributes=True)


class AttackChainIncidentLink(BaseModel):
    """One row in the chain → incident join table, enriched with the
    underlying incident for the UI."""
    role: str | None
    incident: IncidentResponse


class AttackChainDetailResponse(BaseModel):
    """Full chain detail with its constituent incidents."""
    chain: AttackChainResponse
    incidents: list[AttackChainIncidentLink]


class AttackChainStatusUpdate(BaseModel):
    """Request body for PATCH /chains/{id}/status."""
    status: str  # Open | Investigating | Resolved | FalsePositive
    notes: str | None = None


class AttackChainAssign(BaseModel):
    """Request body for PATCH /chains/{id}/assign."""
    assigned_to: str
