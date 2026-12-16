"""Event ingestion and query schemas."""

from pydantic import BaseModel, ConfigDict
from datetime import datetime
from uuid import UUID


class EventIngest(BaseModel):
    """What the agent sends — single event."""
    event_type: str
    timestamp: datetime
    event_details: dict


class EventBatchIngest(BaseModel):
    """Batch event submission — agent sends multiple events at once."""
    events: list[EventIngest]


class EventResponse(BaseModel):
    """Event data returned by query endpoints."""
    id: UUID
    agent_id: UUID
    timestamp: datetime
    event_type: str
    event_id: int | None
    severity_score: float
    details: dict

    model_config = ConfigDict(from_attributes=True)


class EventList(BaseModel):
    """Paginated event list."""
    items: list[EventResponse]
    total: int
    page: int
    limit: int


class ProcessTreeNode(BaseModel):
    """Single node in a process tree visualization."""
    event_id: UUID | None = None  # None for ancestry-only nodes from agent cache
    pid: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    user: str | None = None
    timestamp: datetime | None = None
    children: list["ProcessTreeNode"] = []


class ProcessTreeResponse(BaseModel):
    """Process tree rooted at a specific event."""
    target: ProcessTreeNode
    ancestors: list[ProcessTreeNode]