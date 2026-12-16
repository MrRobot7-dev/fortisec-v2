"""Tests for the IMPACT-01 ransomware precursor composite rule."""

import pytest
from unittest.mock import AsyncMock
from app.detection.rules.ransomware_precursor import RansomwarePrecursorCompositeRule
from app.detection.rules._lib.redis_keys import ransomware_precursor_key


@pytest.fixture
def rule():
    return RansomwarePrecursorCompositeRule()


def make_event():
    """Composite reads Redis state only — event payload is incidental.
    We still pass a plausible-shaped event since the rule reads
    `details.computer` for incident metadata."""
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": 4688,
            "computer": "LAB-005",
        },
    }


@pytest.mark.asyncio
async def test_below_threshold_no_fire(rule, detection_context):
    """SCARD < 2 → no incident."""
    detection_context.redis_client.scard = AsyncMock(return_value=1)
    detection_context.redis_client.exists = AsyncMock(return_value=0)
    assert await rule.evaluate(make_event(), detection_context) is None


@pytest.mark.asyncio
async def test_zero_signals_no_fire(rule, detection_context):
    detection_context.redis_client.scard = AsyncMock(return_value=0)
    detection_context.redis_client.exists = AsyncMock(return_value=0)
    assert await rule.evaluate(make_event(), detection_context) is None


@pytest.mark.asyncio
async def test_two_signals_fires_critical(rule, detection_context):
    """Two distinct contributor signals = composite Critical."""
    detection_context.redis_client.scard = AsyncMock(return_value=2)
    detection_context.redis_client.exists = AsyncMock(return_value=0)
    detection_context.redis_client.set = AsyncMock()
    detection_context.redis_client.smembers = AsyncMock(
        return_value={b"shadow_copy_deletion", b"event_log_cleared"}
    )

    result = await rule.evaluate(make_event(), detection_context)
    assert result is not None
    assert result.severity == "Critical"
    assert result.risk_score == 95.0
    assert result.mitre_technique == "T1486"
    assert result.metadata["signal_count"] == 2
    assert set(result.metadata["contributing_signals"]) == {
        "shadow_copy_deletion",
        "event_log_cleared",
    }


@pytest.mark.asyncio
async def test_cooldown_active_no_refire(rule, detection_context):
    """If the cooldown key already exists, suppress."""
    detection_context.redis_client.scard = AsyncMock(return_value=3)
    detection_context.redis_client.exists = AsyncMock(return_value=1)
    assert await rule.evaluate(make_event(), detection_context) is None


@pytest.mark.asyncio
async def test_cooldown_key_is_set_after_firing(rule, detection_context):
    """First composite fire must set the cooldown key so the rule does not
    re-fire on every event in the 5-minute window."""
    detection_context.redis_client.scard = AsyncMock(return_value=2)
    detection_context.redis_client.exists = AsyncMock(return_value=0)
    set_mock = AsyncMock()
    detection_context.redis_client.set = set_mock
    detection_context.redis_client.smembers = AsyncMock(
        return_value={b"shadow_copy_deletion", b"mass_file_encryption"}
    )

    await rule.evaluate(make_event(), detection_context)

    # Expect set() called with the cooldown key + an ex= TTL argument.
    set_mock.assert_called_once()
    call_args = set_mock.call_args
    assert call_args[0][0].endswith(":cooldown")
    assert call_args[1].get("ex") == 300


@pytest.mark.asyncio
async def test_string_members_handled(rule, detection_context):
    """Some Redis clients return str rather than bytes — rule must handle both."""
    detection_context.redis_client.scard = AsyncMock(return_value=2)
    detection_context.redis_client.exists = AsyncMock(return_value=0)
    detection_context.redis_client.set = AsyncMock()
    detection_context.redis_client.smembers = AsyncMock(
        return_value={"security_tool_killed", "boot_recovery_disabled"}
    )

    result = await rule.evaluate(make_event(), detection_context)
    assert result is not None
    assert "security_tool_killed" in result.metadata["contributing_signals"]
    assert "boot_recovery_disabled" in result.metadata["contributing_signals"]


@pytest.mark.asyncio
async def test_redis_error_returns_none(rule, detection_context):
    """If Redis is down the composite must fail-closed — never raise."""
    detection_context.redis_client.scard = AsyncMock(side_effect=Exception("redis down"))
    assert await rule.evaluate(make_event(), detection_context) is None


@pytest.mark.asyncio
async def test_uses_correct_redis_key(rule, detection_context):
    """Rule must read from the namespaced helper key, not a raw string."""
    detection_context.redis_client.scard = AsyncMock(return_value=0)
    detection_context.redis_client.exists = AsyncMock(return_value=0)

    await rule.evaluate(make_event(), detection_context)
    expected_key = ransomware_precursor_key("test-agent-001")
    detection_context.redis_client.scard.assert_called_with(expected_key)
