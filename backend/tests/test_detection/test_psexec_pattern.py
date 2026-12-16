"""Tests for the PsExec Lateral Movement rule (LM-01)."""

import pytest
from app.detection.rules.psexec_pattern import PsExecPatternRule


@pytest.fixture
def rule():
    return PsExecPatternRule()


def make_event(parent: str, child: str, command_line: str = ""):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": 4688,
            "parent_process_name": parent,
            "process_name": child,
            "command_line": command_line,
            "user": "LAB\\charlie",
            "computer": "LAB-009",
        },
    }


# --- TARGET SIDE: parent = PSEXESVC.exe ---------------------------------


@pytest.mark.asyncio
async def test_target_side_shell_descendant_critical(rule, detection_context):
    """PSEXESVC → cmd.exe is the textbook incoming-lateral signal."""
    result = await rule.evaluate(
        make_event("C:\\Windows\\PSEXESVC.exe", "C:\\Windows\\System32\\cmd.exe"),
        detection_context,
    )
    assert result is not None
    assert result.metadata["side"] == "target"
    assert result.severity == "Critical"
    assert result.mitre_technique == "T1569.002"


@pytest.mark.asyncio
async def test_target_side_non_shell_high(rule, detection_context):
    """PSEXESVC → notepad.exe still fires but at lower score."""
    result = await rule.evaluate(
        make_event("PSEXESVC.exe", "notepad.exe"),
        detection_context,
    )
    assert result is not None
    assert result.metadata["side"] == "target"
    # base 82 (no shell bonus) → High band
    assert result.severity == "High"


# --- SOURCE SIDE: process is a PsExec-family tool -----------------------


@pytest.mark.asyncio
async def test_source_side_basic_psexec(rule, detection_context):
    result = await rule.evaluate(
        make_event("cmd.exe", "C:\\Tools\\PsExec.exe", "psexec.exe -accepteula -i 1"),
        detection_context,
    )
    assert result is not None
    assert result.metadata["side"] == "source"
    assert result.mitre_technique == "T1021.002"


@pytest.mark.asyncio
async def test_source_side_unc_target_scores_higher(rule, detection_context):
    """A UNC target indicates real remote execution intent."""
    result_basic = await rule.evaluate(
        make_event("cmd.exe", "psexec.exe", "psexec.exe -i 1 cmd.exe"),
        detection_context,
    )
    result_unc = await rule.evaluate(
        make_event("cmd.exe", "psexec.exe", "psexec.exe \\\\target /s cmd.exe"),
        detection_context,
    )
    assert result_basic is not None and result_unc is not None
    assert result_unc.risk_score > result_basic.risk_score


@pytest.mark.asyncio
async def test_source_side_paexec_also_matches(rule, detection_context):
    """PAExec is a third-party PsExec clone — included in LATERAL_TOOLS."""
    result = await rule.evaluate(
        make_event("cmd.exe", "paexec.exe", "paexec.exe \\\\target -s cmd.exe"),
        detection_context,
    )
    assert result is not None
    assert result.metadata["side"] == "source"


# --- Negative cases ------------------------------------------------------


@pytest.mark.asyncio
async def test_unrelated_process_no_fire(rule, detection_context):
    result = await rule.evaluate(
        make_event("explorer.exe", "notepad.exe"),
        detection_context,
    )
    assert result is None


@pytest.mark.asyncio
async def test_non_4688_event_no_fire(rule, detection_context):
    event = make_event("PSEXESVC.exe", "cmd.exe")
    event["details"]["event_id"] = 4625
    assert await rule.evaluate(event, detection_context) is None
