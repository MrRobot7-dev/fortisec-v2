"""User management schemas — admin-only CRUD."""

import datetime
import uuid
from typing import Literal
from pydantic import BaseModel, Field


Role = Literal["admin", "analyst", "viewer"]


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=4, max_length=128)
    full_name: str | None = Field(default=None, max_length=255)
    role: Role = "analyst"


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, max_length=255)
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=4, max_length=128)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class UserResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str | None = None
    role: str
    is_active: bool
    created_at: datetime.datetime
    last_login: datetime.datetime | None = None

    class Config:
        from_attributes = True
