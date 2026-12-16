"""
FastAPI dependency injection guards.

Two separate auth mechanisms:
  1. get_current_user    — for dashboard API endpoints (JWT in Bearer header)
  2. get_authenticated_agent — for agent endpoints (API key in X-Agent-Key header)

Usage in route handlers:
    @router.get("/incidents")
    async def list_incidents(user: User = Depends(get_current_user)):
        ...

    @router.post("/events/ingest")
    async def ingest(agent: Agent = Depends(get_authenticated_agent)):
        ...
"""

from fastapi import Depends, HTTPException, status, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.db.database import get_db
from app.db.models import Agent, User
from app.auth.jwt import decode_token
from app.auth.api_keys import hash_api_key

# HTTPBearer extracts the token from "Authorization: Bearer <token>"
bearer_scheme = HTTPBearer()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    Validates JWT and returns the authenticated user.
    Used by all dashboard API endpoints.

    Raises 401 if:
      - Token is missing or malformed
      - Token is expired
      - Token type is not 'access'
      - User doesn't exist or is deactivated
    """
    payload = decode_token(credentials.credentials)
    if not payload or payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    email = payload.get("sub")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject claim",
        )

    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()

    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or deactivated",
        )

    return user


async def get_authenticated_agent(
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
    db: AsyncSession = Depends(get_db),
) -> Agent:
    """
    Validates the agent's API key header.
    Used by event ingestion and heartbeat endpoints.

    The agent sends its raw API key in the X-Agent-Key header.
    We hash it and look up the agent by hash.

    Raises 401 if:
      - Header is missing
      - No agent found with matching key hash
    """
    key_hash = hash_api_key(x_agent_key)
    result = await db.execute(
        select(Agent).where(Agent.api_key_hash == key_hash)
    )
    agent = result.scalar_one_or_none()

    if not agent:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )

    return agent