"""Pydantic schemas for the suppression API."""

from __future__ import annotations

import datetime
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


VALID_OPERATORS = {"eq", "contains", "regex"}
VALID_FIELDS = {
    "hostname",
    "agent_id",
    "username",
    "process_name",
    "command_line",
    "parent_process",
}


class SuppressionCreate(BaseModel):
    rule_name: str | None = Field(
        default=None,
        description=(
            "Detection rule this suppression applies to. Null = applies "
            "to every rule (use with care; usually scope by rule)."
        ),
    )
    match_field: str = Field(description="Field name to inspect")
    match_operator: str = Field(default="eq", description="eq | contains | regex")
    match_value: str = Field(min_length=1, max_length=1024)
    expires_at: datetime.datetime | None = None
    reason: str | None = Field(default=None, max_length=2000)

    @field_validator("match_field")
    @classmethod
    def _validate_field(cls, v: str) -> str:
        if v not in VALID_FIELDS:
            raise ValueError(
                f"match_field must be one of: {sorted(VALID_FIELDS)}"
            )
        return v

    @field_validator("match_operator")
    @classmethod
    def _validate_op(cls, v: str) -> str:
        if v not in VALID_OPERATORS:
            raise ValueError(
                f"match_operator must be one of: {sorted(VALID_OPERATORS)}"
            )
        return v


class SuppressionResponse(BaseModel):
    id: UUID
    rule_name: str | None
    match_field: str
    match_operator: str
    match_value: str
    is_active: bool
    expires_at: datetime.datetime | None
    created_by: str | None
    reason: str | None
    created_at: datetime.datetime
    hit_count: int
    last_hit_at: datetime.datetime | None

    model_config = {"from_attributes": True}
