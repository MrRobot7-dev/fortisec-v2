"""Tests for the Token Elevation detection rule."""

import pytest
from app.detection.rules.token_elevation import TokenElevationRule


@pytest.fixture
def rule():
    return TokenElevationRule()


def make_event(privileges="", event_id=4672):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "privileges": privileges,
            "user": "TestUser",
            "computer": "WORKSTATION1",
        },
    }


@pytest.mark.asyncio
async def test_detects_debug_privilege(rule, detection_context):
    event = make_event(privileges="SeDebugPrivilege")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.mitre_technique == "T1134"
    assert "SeDebugPrivilege" in result.description


@pytest.mark.asyncio
async def test_multiple_dangerous_privileges(rule, detection_context):
    event = make_event(privileges="SeDebugPrivilege, SeTcbPrivilege, SeLoadDriverPrivilege")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.risk_score == 70.0  # 40 + (3 * 10)
    assert result.severity == "High"


@pytest.mark.asyncio
async def test_ignores_benign_privileges(rule, detection_context):
    event = make_event(privileges="SeChangeNotifyPrivilege, SeIncreaseWorkingSetPrivilege")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_wrong_event_id(rule, detection_context):
    event = make_event(privileges="SeDebugPrivilege", event_id=4688)
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_risk_score_capped(rule, detection_context):
    """7 dangerous privs: 40 + 70 = 110 -> capped at 90."""
    all_privs = ", ".join([
        "SeDebugPrivilege", "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege",
        "SeLoadDriverPrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
    ])
    event = make_event(privileges=all_privs)
    result = await rule.evaluate(event, detection_context)
    assert result.risk_score == 90.0
