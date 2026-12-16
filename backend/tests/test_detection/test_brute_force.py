"""Tests for the Brute Force detection rule."""

import pytest
from unittest.mock import AsyncMock
from app.detection.rules.brute_force import BruteForceRule


@pytest.fixture
def rule():
    return BruteForceRule()


def make_event(user="victim", event_id=4625):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "user": user,
            "source_ip": "192.168.1.100",
            "computer": "WORKSTATION1",
        },
    }


@pytest.mark.asyncio
async def test_below_threshold_no_detection(rule, detection_context):
    """Under 5 failures should not fire."""
    detection_context.redis_client.incr = AsyncMock(return_value=3)
    detection_context.redis_client.expire = AsyncMock()
    result = await rule.evaluate(make_event(), detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_at_threshold_fires(rule, detection_context):
    """Exactly at threshold should fire."""
    detection_context.redis_client.incr = AsyncMock(return_value=5)
    result = await rule.evaluate(make_event(), detection_context)
    assert result is not None
    assert result.rule_name == "Brute Force Attempt"
    assert result.severity == "Medium"
    assert result.mitre_technique == "T1110.001"


@pytest.mark.asyncio
async def test_severity_escalation_high(rule, detection_context):
    detection_context.redis_client.incr = AsyncMock(return_value=10)
    result = await rule.evaluate(make_event(), detection_context)
    assert result.severity == "High"
    assert result.risk_score == 75.0


@pytest.mark.asyncio
async def test_severity_escalation_critical(rule, detection_context):
    detection_context.redis_client.incr = AsyncMock(return_value=20)
    result = await rule.evaluate(make_event(), detection_context)
    assert result.severity == "Critical"
    assert result.risk_score == 90.0


@pytest.mark.asyncio
async def test_first_failure_sets_ttl(rule, detection_context):
    """First failure (count=1) should set TTL on the counter key."""
    detection_context.redis_client.incr = AsyncMock(return_value=1)
    detection_context.redis_client.expire = AsyncMock()
    await rule.evaluate(make_event(), detection_context)
    detection_context.redis_client.expire.assert_called_once()


@pytest.mark.asyncio
async def test_ignores_empty_username(rule, detection_context):
    event = make_event(user="-")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_wrong_event_id(rule, detection_context):
    event = make_event(event_id=4688)
    result = await rule.evaluate(event, detection_context)
    assert result is None
