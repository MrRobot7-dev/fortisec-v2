"""Tests for the Suspicious Parent-Child detection rule."""

import pytest
from app.detection.rules.parent_child import SuspiciousParentChildRule


@pytest.fixture
def rule():
    return SuspiciousParentChildRule()


def make_event(parent="", child="", command_line="", event_id=4688):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "parent_process_name": parent,
            "process_name": child,
            "command_line": command_line,
            "user": "TestUser",
            "computer": "WORKSTATION1",
        },
    }


@pytest.mark.asyncio
async def test_office_spawns_shell_critical(rule, detection_context):
    event = make_event(parent="C:\\Program Files\\Microsoft Office\\WINWORD.EXE", child="cmd.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.severity == "Critical"
    assert result.risk_score == 90.0
    assert result.mitre_technique == "T1204.002"


@pytest.mark.asyncio
async def test_office_spawns_powershell(rule, detection_context):
    event = make_event(parent="C:\\Office\\EXCEL.EXE", child="powershell.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.severity == "Critical"


@pytest.mark.asyncio
async def test_script_host_spawns_shell(rule, detection_context):
    event = make_event(parent="C:\\Windows\\mshta.exe", child="powershell.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.severity == "High"
    assert result.mitre_technique == "T1059.001"


@pytest.mark.asyncio
async def test_wmi_spawns_cmd(rule, detection_context):
    event = make_event(parent="C:\\Windows\\System32\\wbem\\wmiprvse.exe", child="cmd.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.mitre_technique == "T1047"


@pytest.mark.asyncio
async def test_browser_spawns_shell_medium(rule, detection_context):
    event = make_event(parent="C:\\Program Files\\Google\\chrome.exe", child="cmd.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.severity == "Medium"


@pytest.mark.asyncio
async def test_encoded_powershell_escalation(rule, detection_context):
    """Encoded command in child should boost risk score."""
    event = make_event(
        parent="C:\\Office\\WINWORD.EXE",
        child="powershell.exe",
        command_line="powershell.exe -enc SQBFAFgA",
    )
    result = await rule.evaluate(event, detection_context)
    assert result.risk_score > 90.0  # base 90 + 15 = capped at 95


@pytest.mark.asyncio
async def test_benign_parent_child(rule, detection_context):
    event = make_event(parent="explorer.exe", child="notepad.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_wrong_event_id(rule, detection_context):
    event = make_event(parent="winword.exe", child="cmd.exe", event_id=4625)
    result = await rule.evaluate(event, detection_context)
    assert result is None
