"""
Backend security startup checks.

Run during FastAPI lifespan, AFTER ``seed_default_users`` and BEFORE the
detection workers come up.

In ``environment="production"`` the backend will REFUSE to start when any
of the following insecure defaults are still in place:

  1. ``settings.jwt_secret_key`` equals the shipped default sentinel.
  2. Any of the seeded demo users (admin/analyst/viewer) still has the
     default password baked into ``seed_default_users``.

In non-production environments the same checks emit warnings to stdout
and to the structured logger but do not block startup, so dev/testing
remains friction-free.
"""
from __future__ import annotations

import logging
from sqlalchemy import select

from app.auth.jwt import verify_password
from app.db.database import AsyncSessionLocal
from app.db.models import User


logger = logging.getLogger("fortisec.security")


DEFAULT_JWT_SECRET = "CHANGE-ME-IN-PRODUCTION"

# (email, password) pairs that `seed_default_users` writes on first run.
# If any of these still verifies, the deployment has not changed the
# default. The triple is checked even outside production so the operator
# sees a clear warning during the pilot's first boot.
DEFAULT_USER_CREDENTIALS: list[tuple[str, str]] = [
    ("admin@fortisec.local",   "admin"),
    ("analyst@fortisec.local", "analyst"),
    ("viewer@fortisec.local",  "viewer"),
]


class InsecureProductionDeployment(RuntimeError):
    """Raised in production when an insecure default is detected."""


async def check_security_posture(settings) -> list[str]:
    """Audit the backend for known insecure defaults.

    Returns the list of problem strings found. In production, also
    raises :class:`InsecureProductionDeployment` so the lifespan handler
    fails fast and ``uvicorn`` exits non-zero — operators must act.
    """
    problems: list[str] = []

    # ---- 1. JWT secret -----------------------------------------------
    if settings.jwt_secret_key == DEFAULT_JWT_SECRET:
        problems.append(
            "FORTISEC_JWT_SECRET_KEY is the shipped default sentinel. "
            "Generate a fresh value with "
            "`python -c \"import secrets; print(secrets.token_urlsafe(64))\"` "
            "and set it in your environment/.env file."
        )

    # ---- 2. Default seeded passwords --------------------------------
    async with AsyncSessionLocal() as db:
        for email, plain_default in DEFAULT_USER_CREDENTIALS:
            user = (await db.execute(
                select(User).where(User.email == email)
            )).scalar_one_or_none()
            if user is None:
                continue
            try:
                if verify_password(plain_default, user.password_hash):
                    problems.append(
                        f"User '{email}' still has the default seeded password "
                        f"('{plain_default}'). Change it via the dashboard or "
                        f"API before exposing this instance."
                    )
            except Exception:
                # bcrypt may raise on malformed hashes; treat as no-default-match.
                continue

    # ---- Report -------------------------------------------------------
    is_production = (settings.environment or "").lower() == "production"

    if not problems:
        logger.info("Security posture: no insecure defaults detected")
        return problems

    banner = "SECURITY POSTURE ISSUES"
    print(f"\n{'!' * 60}\n  {banner}\n{'!' * 60}")
    for p in problems:
        print(f"  - {p}")
        logger.warning(f"security_posture_issue: {p}")
    print(f"{'!' * 60}\n")

    if is_production:
        raise InsecureProductionDeployment(
            f"Refusing to start with {len(problems)} insecure default(s) in production. "
            "See log above for the list."
        )

    return problems
