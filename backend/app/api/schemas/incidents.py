"""Incident lifecycle schemas."""

from pydantic import BaseModel, ConfigDict
from datetime import datetime
from uuid import UUID
from app.api.schemas.events import EventResponse


class IncidentResponse(BaseModel):
    """Incident data returned by list/detail endpoints."""
    id: UUID
    agent_id: UUID
    rule_name: str
    severity: str
    risk_score: float
    status: str
    assigned_to: str | None
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None
    event_count: int
    mitre_tactic: str | None
    mitre_technique: str | None
    incident_metadata: dict | None
    notes: str | None

    model_config = ConfigDict(from_attributes=True)


class IncidentDetailResponse(BaseModel):
    """Full incident with linked events and MITRE info.
    Returned by the drill-down endpoint."""
    incident: IncidentResponse
    related_events: list[EventResponse]
    mitre_info: dict | None


class IncidentStatusUpdate(BaseModel):
    """Request body for PATCH /incidents/{id}/status."""
    status: str  # Open | Investigating | Resolved | FalsePositive
    notes: str | None = None


class IncidentAssign(BaseModel):
    """Request body for PATCH /incidents/{id}/assign."""
    assigned_to: str