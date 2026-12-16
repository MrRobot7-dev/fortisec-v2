"""Tests for the Redis-backed rate-limit primitives (Phase 6)."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from fastapi import HTTPException

from app.security.rate_limit import (
    login_check_lockout,
    login_clear,
    login_record_failure,
    per_agent_ingestion_check,
)


# ── Helpers ────────────────────────────────────────────────────────────

def _fake_request(ip: str = "203.0.113.7", fwd: str | None = None):
    request = MagicMock()
    request.client.host = ip
    headers = {}
    if fwd is not None:
        headers["x-forwarded-for"] = fwd
    request.headers = headers
    return request


# ── per_agent_ingestion_check ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_per_agent_under_limit_does_not_raise():
    redis = AsyncMock()
    redis.incrby = AsyncMock(return_value=50)
    redis.expire = AsyncMock()
    # Limit 600, batch_size 20, count returned 50 — well under.
    await per_agent_ingestion_check(redis, "agent-1", limit_per_minute=600, batch_size=20)
    redis.incrby.assert_awaited_once()


@pytest.mark.asyncio
async def test_per_agent_over_limit_raises_429():
    redis = AsyncMock()
    redis.incrby = AsyncMock(return_value=900)
    redis.expire = AsyncMock()
    with pytest.raises(HTTPException) as exc:
        await per_agent_ingestion_check(redis, "agent-1", limit_per_minute=600, batch_size=50)
    assert exc.value.status_code == 429
    assert "Retry-After" in exc.value.headers


@pytest.mark.asyncio
async def test_per_agent_first_write_sets_ttl():
    redis = AsyncMock()
    # batch_size 5 and first INCRBY returns exactly the batch size → first call this bucket.
    redis.incrby = AsyncMock(return_value=5)
    redis.expire = AsyncMock()
    await per_agent_ingestion_check(redis, "agent-1", limit_per_minute=600, batch_size=5)
    redis.expire.assert_awaited_once()


@pytest.mark.asyncio
async def test_per_agent_redis_error_fails_open():
    """Redis outage must not break ingestion — fail open."""
    redis = AsyncMock()
    redis.incrby = AsyncMock(side_effect=Exception("redis down"))
    # Should not raise — quietly allows the batch.
    await per_agent_ingestion_check(redis, "agent-1", limit_per_minute=10, batch_size=5)


@pytest.mark.asyncio
async def test_per_agent_zero_limit_disables():
    redis = AsyncMock()
    redis.incrby = AsyncMock(return_value=10_000)
    await per_agent_ingestion_check(redis, "agent-1", limit_per_minute=0, batch_size=1)
    redis.incrby.assert_not_called()


# ── Login lockout ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_login_lockout_first_visit_does_not_raise():
    redis = AsyncMock()
    redis.get = AsyncMock(return_value=None)
    await login_check_lockout(redis, _fake_request(), max_failures=5, window_seconds=900)


@pytest.mark.asyncio
async def test_login_lockout_under_threshold_does_not_raise():
    redis = AsyncMock()
    redis.get = AsyncMock(return_value=b"3")
    await login_check_lockout(redis, _fake_request(), max_failures=5, window_seconds=900)


@pytest.mark.asyncio
async def test_login_lockout_at_threshold_raises():
    redis = AsyncMock()
    redis.get = AsyncMock(return_value=b"5")
    redis.ttl = AsyncMock(return_value=600)
    with pytest.raises(HTTPException) as exc:
        await login_check_lockout(redis, _fake_request(), max_failures=5, window_seconds=900)
    assert exc.value.status_code == 429


@pytest.mark.asyncio
async def test_login_record_failure_increments_and_returns_count():
    redis = AsyncMock()
    redis.incr = AsyncMock(return_value=3)
    redis.expire = AsyncMock()
    count = await login_record_failure(redis, _fake_request(), window_seconds=900)
    assert count == 3
    # Only first failure should set TTL.
    redis.expire.assert_not_called()


@pytest.mark.asyncio
async def test_login_record_first_failure_sets_ttl():
    redis = AsyncMock()
    redis.incr = AsyncMock(return_value=1)
    redis.expire = AsyncMock()
    await login_record_failure(redis, _fake_request(), window_seconds=900)
    redis.expire.assert_awaited_once()


@pytest.mark.asyncio
async def test_login_clear_deletes_key():
    redis = AsyncMock()
    redis.delete = AsyncMock()
    await login_clear(redis, _fake_request())
    redis.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_login_lockout_honours_x_forwarded_for():
    """Behind a reverse proxy the X-Forwarded-For header is the real IP."""
    redis = AsyncMock()
    redis.get = AsyncMock(return_value=b"99")
    redis.ttl = AsyncMock(return_value=60)
    req = _fake_request(ip="10.0.0.1", fwd="198.51.100.42, 10.0.0.1")
    with pytest.raises(HTTPException):
        await login_check_lockout(redis, req, max_failures=5, window_seconds=900)
    # Verify the key checked was based on the X-Forwarded-For first hop.
    assert "198.51.100.42" in redis.get.call_args.args[0]
