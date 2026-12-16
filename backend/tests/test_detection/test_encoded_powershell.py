"""Tests for the Encoded PowerShell detection rule."""

import pytest
from app.detection.rules.encoded_powershell import EncodedPowerShellRule


@pytest.fixture
def rule():
    return EncodedPowerShellRule()


def make_event(process_name="powershell.exe", command_line="", event_id=4688):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "process_name": process_name,
            "command_line": command_line,
            "user": "TestUser",
            "computer": "WORKSTATION1",
        },
    }


@pytest.mark.asyncio
async def test_detects_encoded_command(rule, detection_context):
    event = make_event(command_line="powershell.exe -enc SQBFAFgA")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.rule_name == "Encoded PowerShell Execution"
    assert result.mitre_technique == "T1059.001"


@pytest.mark.asyncio
async def test_detects_truncated_flag(rule, detection_context):
    """PowerShell accepts -e, -en, -enc as abbreviations."""
    event = make_event(command_line="powershell.exe -e SQBFAFgA")
    result = await rule.evaluate(event, detection_context)
    assert result is not None


@pytest.mark.asyncio
async def test_ignores_benign_powershell(rule, detection_context):
    event = make_event(command_line="powershell.exe -File script.ps1")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_non_powershell(rule, detection_context):
    event = make_event(process_name="notepad.exe", command_line="-enc something")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_wrong_event_id(rule, detection_context):
    event = make_event(event_id=4625, command_line="powershell -enc SQB")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_risk_score_increases_with_flags(rule, detection_context):
    event_low = make_event(command_line="powershell.exe -enc SQBFAFgA")
    event_high = make_event(
        command_line="powershell.exe -enc SQBFAFgA -windowstyle hidden -noprofile -noninteractive"
    )
    result_low = await rule.evaluate(event_low, detection_context)
    result_high = await rule.evaluate(event_high, detection_context)
    assert result_high.risk_score > result_low.risk_score


@pytest.mark.asyncio
async def test_detects_pwsh(rule, detection_context):
    """Should detect PowerShell 7 (pwsh.exe) too."""
    event = make_event(process_name="pwsh.exe", command_line="pwsh.exe -enc SQB")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
