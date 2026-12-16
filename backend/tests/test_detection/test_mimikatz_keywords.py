"""Tests for the Mimikatz Keywords detection rule (CRED-02)."""

import pytest
from app.detection.rules.mimikatz_keywords import MimikatzKeywordsRule


@pytest.fixture
def rule():
    return MimikatzKeywordsRule()


def make_event(command_line: str, process: str = "powershell.exe", event_id: int = 4688):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "process_name": process,
            "command_line": command_line,
            "user": "LAB\\bob",
            "computer": "LAB-007",
        },
    }


@pytest.mark.asyncio
async def test_ignores_non_4688(rule, detection_context):
    event = make_event("sekurlsa::logonpasswords", event_id=4624)
    assert await rule.evaluate(event, detection_context) is None


@pytest.mark.asyncio
async def test_empty_cmdline_no_fire(rule, detection_context):
    event = make_event("")
    assert await rule.evaluate(event, detection_context) is None


@pytest.mark.asyncio
async def test_logonpasswords_fires_critical(rule, detection_context):
    """Classic sekurlsa::logonpasswords keyword — must fire Critical."""
    result = await rule.evaluate(
        make_event("invoke-mimikatz -Command 'sekurlsa::logonpasswords'"),
        detection_context,
    )
    assert result is not None
    assert result.severity == "Critical"
    assert "sekurlsa::logonpasswords" in result.metadata.get("matched_patterns", [])


@pytest.mark.asyncio
async def test_dcsync_critical_override(rule, detection_context):
    """lsadump::dcsync is a Critical-override technique → T1003.006."""
    result = await rule.evaluate(
        make_event("mimikatz.exe \"lsadump::dcsync /domain:corp /user:admin\""),
        detection_context,
    )
    assert result is not None
    assert result.severity == "Critical"
    assert result.mitre_technique == "T1003.006"
    assert result.risk_score == 95.0


@pytest.mark.asyncio
async def test_golden_ticket_critical_override(rule, detection_context):
    """kerberos::golden → Golden Ticket → T1558.001 forced Critical."""
    result = await rule.evaluate(
        make_event("kerberos::golden /user:Administrator /domain:lab /sid:S-1-5-21-x /krbtgt:hash"),
        detection_context,
    )
    assert result is not None
    assert result.mitre_technique == "T1558.001"
    assert result.risk_score == 95.0


@pytest.mark.asyncio
async def test_ptt_pass_the_ticket_override(rule, detection_context):
    """kerberos::ptt → Pass-the-Ticket → T1550.003."""
    result = await rule.evaluate(
        make_event("kerberos::ptt admin.kirbi"),
        detection_context,
    )
    assert result is not None
    assert result.mitre_technique == "T1550.003"
    # Tactic differs for Pass-the-Ticket — verify rule maps it correctly.
    assert result.mitre_tactic == "Defense Evasion"


@pytest.mark.asyncio
async def test_benign_command_no_fire(rule, detection_context):
    result = await rule.evaluate(
        make_event("Get-WmiObject -Class Win32_Process | Select-Object Name"),
        detection_context,
    )
    assert result is None


@pytest.mark.asyncio
async def test_mimikatz_literal_forces_critical(rule, detection_context):
    """A bare 'mimikatz' word still forces Critical even without strong techniques."""
    result = await rule.evaluate(
        make_event("powershell -c \"& C:\\Tools\\mimikatz.exe\""),
        detection_context,
    )
    assert result is not None
    assert result.severity == "Critical"
    assert result.risk_score >= 85.0
