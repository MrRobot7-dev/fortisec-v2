"""Authentication endpoints — login and token management."""

import datetime
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.config import get_settings
from app.db.database import get_db
from app.db.models import User
from app.auth.jwt import verify_password, create_access_token, create_refresh_token
from app.observability.audit import record_audit
from app.queue.redis_client import get_redis
from app.security.rate_limit import (
    login_check_lockout,
    login_clear,
    login_record_failure,
)
from app.api.schemas.auth import LoginRequest, TokenResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticate with email + password, receive JWT tokens.

    Returns:
      - access_token: short-lived (60 min), used for API calls
      - refresh_token: long-lived (7 days), used to get new access tokens

    Phase 6 hardening: a per-source-IP failure counter (Redis) returns
    HTTP 429 after ``settings.login_max_failures`` failed attempts in
    a ``settings.login_lockout_window_seconds`` window. The lockout
    check runs BEFORE the bcrypt password verify so the lockout cannot
    be used as a timing oracle to enumerate valid usernames.
    """
    settings = get_settings()
    redis = None
    try:
        redis = await get_redis()
    except Exception:
        # Redis unavailable — fall back to no rate limiting rather than 5xx.
        pass

    if redis is not None:
        await login_check_lockout(
            redis,
            request,
            max_failures=settings.login_max_failures,
            window_seconds=settings.login_lockout_window_seconds,
        )

    # Find user by email
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()

    if not user or not verify_password(body.password, user.password_hash):
        # Audit failed login attempt
        await record_audit(
            db=db,
            action="user.login_failed",
            resource_type="user",
            resource_id=body.email,
            details={"reason": "invalid_credentials"},
        )
        await db.commit()

        # Bump the lockout counter so repeated attempts converge to 429.
        if redis is not None:
            await login_record_failure(
                redis, request,
                window_seconds=settings.login_lockout_window_seconds,
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    # Update last login timestamp
    user.last_login = datetime.datetime.utcnow()

    # Clear the lockout counter on a successful login.
    if redis is not None:
        await login_clear(redis, request)

    # Audit successful login
    await record_audit(
        db=db,
        action="user.login",
        resource_type="user",
        resource_id=user.email,
        user_id=user.email,
    )

    await db.commit()

    return TokenResponse(
        access_token=create_access_token(user.email, user.role),
        refresh_token=create_refresh_token(user.email),
    )
