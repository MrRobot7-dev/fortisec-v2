"""
Redis-backed rate limiters used by the API surface.

Two consumers:

  per_agent_ingestion_check()
      Called once per /events/ingest/batch request. Increments a
      minute-bucketed counter for the agent. When the bucket exceeds
      ``settings.per_agent_events_per_minute_limit`` the caller raises
      429 and drops the batch. The agent already implements exponential
      backoff on 429 (see internal/transport/https.go).

  login_check_and_record_failure() / login_clear()
      Wrapping for /auth/login. Maintains a per-source-IP failure
      counter with a sliding TTL. After ``settings.login_max_failures``
      failures within the window the endpoint returns 429 for the
      remainder of the window.

All Redis interactions are wrapped in try/except: if Redis is
unavailable, rate limiting silently degrades to "allow everything"
rather than producing a hard outage. The 429s are still emitted
in the happy path which is what we actually care about for the
SOC pilot.
"""
from __future__ import annotations

import datetime
import logging
from typing import Any

from fastapi import HTTPException, Request, status

from app.detection.rules._lib.redis_keys import per_agent_rate_limit_key


logger = logging.getLogger("fortisec.rate_limit")


# ----------------------------------------------------------------------------
# Per-agent ingestion limiter
# ----------------------------------------------------------------------------

async def per_agent_ingestion_check(
    redis: Any,
    agent_id: str,
    limit_per_minute: int,
    batch_size: int = 1,
) -> None:
    """Raise HTTPException 429 if the agent is over its per-minute quota.

    Uses a minute-bucketed key so the counter resets naturally on the
    minute boundary — no need to track precise sliding windows. Acceptable
    smear is ≤1 minute, which is exactly what we want for backpressure.

    ``batch_size`` is added to the counter once per call. Each event in
    a batch counts as one.
    """
    if limit_per_minute <= 0:
        return  # disabled

    bucket = datetime.datetime.utcnow().strftime("%Y%m%d%H%M")
    key = per_agent_rate_limit_key(str(agent_id), bucket)

    try:
        new_count = await redis.incrby(key, batch_size)
        if new_count == batch_size:
            # First write in this bucket — set TTL so old buckets get GC'd.
            await redis.expire(key, 70)
    except Exception as exc:
        logger.warning(f"rate_limit redis error (allow): {exc}")
        return

    if new_count > limit_per_minute:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Per-agent ingestion limit exceeded: "
                f"{new_count}/{limit_per_minute} events this minute"
            ),
            headers={"Retry-After": "60"},
        )


# ----------------------------------------------------------------------------
# Login-failure limiter
# ----------------------------------------------------------------------------

def _client_ip(request: Request) -> str:
    """Return the apparent source IP, honouring ``X-Forwarded-For`` when
    the backend is sitting behind a reverse proxy (Nginx / Caddy)."""
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _login_key(ip: str) -> str:
    return f"fortisec:login:fails:{ip}"


async def login_check_lockout(
    redis: Any, request: Request, max_failures: int, window_seconds: int,
) -> None:
    """Raise 429 if the source IP is currently locked out.

    Called once at the very start of /auth/login *before* the user
    lookup — keeps login enumeration timing-attack-free and prevents
    the bcrypt work from running on locked-out IPs.
    """
    ip = _client_ip(request)
    try:
        count_raw = await redis.get(_login_key(ip))
    except Exception:
        return  # fail-open
    if count_raw is None:
        return
    try:
        count = int(count_raw)
    except (TypeError, ValueError):
        return
    if count >= max_failures:
        try:
            ttl = await redis.ttl(_login_key(ip))
        except Exception:
            ttl = window_seconds
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed logins from this IP. Try again in {max(int(ttl), 1)}s.",
            headers={"Retry-After": str(max(int(ttl), 1))},
        )


async def login_record_failure(
    redis: Any, request: Request, window_seconds: int,
) -> int:
    """Increment the per-IP failure counter. Returns the new count."""
    ip = _client_ip(request)
    key = _login_key(ip)
    try:
        new_count = await redis.incr(key)
        if new_count == 1:
            await redis.expire(key, window_seconds)
        return int(new_count)
    except Exception:
        return 0


async def login_clear(redis: Any, request: Request) -> None:
    """Clear the failure counter on a successful login."""
    ip = _client_ip(request)
    try:
        await redis.delete(_login_key(ip))
    except Exception:
        pass
