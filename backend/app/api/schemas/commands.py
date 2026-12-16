"""Command channel schemas — backend ↔ agent control plane."""

from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, ConfigDict, field_validator


# Allowed command types — keep this list tight. Adding new actions
# requires both a backend schema entry AND a Go-side executor.
COMMAND_TYPES = {
    "kill_process",       # parameters: {"pid": "0x1234"}  or  {"pid_decimal": 4660}
    "quarantine_file",    # parameters: {"file_path": "C:\\..."}
    "ping",               # parameters: {}  — no-op, used to test command channel
}

COMMAND_STATUSES = {"pending", "sent", "executed", "failed"}


class CommandIssue(BaseModel):
    """Analyst issues a new command from the dashboard."""
    command_type: str
    parameters: dict = {}

    @field_validator("command_type")
    @classmethod
    def validate_type(cls, v: str) -> str:
        if v not in COMMAND_TYPES:
            raise ValueError(f"command_type must be one of {sorted(COMMAND_TYPES)}")
        return v


class CommandAck(BaseModel):
    """Agent reports execution result."""
    status: str   # "executed" | "failed"
    result: dict = {}

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        if v not in ("executed", "failed"):
            raise ValueError("status must be 'executed' or 'failed'")
        return v


class CommandResponse(BaseModel):
    """Command record returned by list/poll endpoints."""
    id: UUID
    agent_id: UUID
    command_type: str
    parameters: dict
    status: str
    created_by: str | None
    created_at: datetime
    completed_at: datetime | None
    result: dict | None

    model_config = ConfigDict(from_attributes=True)
