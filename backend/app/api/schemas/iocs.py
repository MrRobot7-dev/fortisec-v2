"""IOC (Indicator of Compromise) schemas."""

from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, ConfigDict, field_validator


SUPPORTED_TYPES = {"sha256", "md5", "ip", "domain"}
SUPPORTED_SEVERITIES = {"Critical", "High", "Medium", "Low"}


class IOCCreate(BaseModel):
    """Request body for POST /iocs — manually add an indicator."""
    ioc_type: str
    value: str
    severity: str = "High"
    source: str = "manual"
    description: str | None = None
    expires_at: datetime | None = None

    @field_validator("ioc_type")
    @classmethod
    def validate_type(cls, v: str) -> str:
        v = v.lower().strip()
        if v not in SUPPORTED_TYPES:
            raise ValueError(f"ioc_type must be one of {sorted(SUPPORTED_TYPES)}")
        return v

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        if v not in SUPPORTED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(SUPPORTED_SEVERITIES)}")
        return v

    @field_validator("value")
    @classmethod
    def normalize_value(cls, v: str) -> str:
        v = v.strip().lower()
        if not v:
            raise ValueError("value cannot be empty")
        return v


class IOCResponse(BaseModel):
    """IOC data returned by list/detail endpoints."""
    id: UUID
    ioc_type: str
    value: str
    severity: str
    source: str
    description: str | None
    first_seen: datetime
    last_seen: datetime
    expires_at: datetime | None
    is_active: bool
    hit_count: int

    model_config = ConfigDict(from_attributes=True)
