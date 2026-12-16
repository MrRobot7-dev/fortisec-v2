"""Tests for the AMSI Bypass detection rule (DE-03)."""

import pytest
from app.detection.rules.amsi_bypass import AMSIBypassRule


@pytest.fixture
def rule():
    return AMSIBypassRule()


def make_event(command_line: str, process: str = "powershell.exe", event_id: int = 4688):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "process_name": process,
            "command_line": command_line,
            "user": "STUDENT01\\alice",
            "computer": "LAB-001",
        },
    }


@pytest.mark.asyncio
async def test_ignores_non_4688(rule, detection_context):
    """Anything other than process creation is ignored."""
    event = make_event("System.Management.Automation.AmsiUtils", event_id=4625)
    assert await rule.evaluate(event, detection_context) is None


@pytest.mark.asyncio
async def test_ignores_non_powershell(rule, detection_context):
    """Same payload in cmd.exe doesn't fire — pattern is PS-specific."""
    event = make_event("System.Management.Automation.AmsiUtils", process="cmd.exe")
    assert await rule.evaluate(event, detection_context) is None


@pytest.mark.asyncio
async def test_pwsh_also_matches(rule, detection_context):
    """PowerShell 7 (pwsh.exe) is in scope."""
    event = make_event(
        "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')",
        process="C:\\Program Files\\PowerShell\\7\\pwsh.exe",
    )
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert "amsi_utils_reference" in result.metadata["patterns_matched"]


@pytest.mark.asyncio
async def test_amsi_utils_pattern_fires_critical(rule, detection_context):
    """Classic [Ref].Assembly.GetType(...AmsiUtils...) one-liner."""
    cmd = (
        "$a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');"
        "$a.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)"
    )
    result = await rule.evaluate(make_event(cmd), detection_context)
    assert result is not None
    # base 45 + 30 (amsi_utils) + 30 (amsi_init_failed) = 105 → clamped 95 → Critical
    assert result.risk_score >= 85.0
    assert result.severity == "Critical"
    assert result.mitre_technique == "T1562.001"


@pytest.mark.asyncio
async def test_single_pattern_only_high_or_medium(rule, detection_context):
    """A lone AMSI.dll reference is suspicious but not maximally so."""
    cmd = "Add-Type -AssemblyName amsi.dll  # legitimate-looking ref"
    result = await rule.evaluate(make_event(cmd), detection_context)
    assert result is not None
    # base 45 + 25 (amsi_dll) = 70 → High
    assert result.severity in ("Medium", "High")


@pytest.mark.asyncio
async def test_no_amsi_pattern_no_fire(rule, detection_context):
    """Benign PowerShell does not trigger the rule."""
    event = make_event("Get-Process | Where-Object {$_.CPU -gt 100}")
    assert await rule.evaluate(event, detection_context) is None


@pytest.mark.asyncio
async def test_empty_command_line_no_fire(rule, detection_context):
    event = make_event("")
    assert await rule.evaluate(event, detection_context) is None
