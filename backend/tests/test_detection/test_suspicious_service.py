"""Tests for the Suspicious Service Installation detection rule."""

import pytest
from app.detection.rules.suspicious_service import SuspiciousServiceRule


@pytest.fixture
def rule():
    return SuspiciousServiceRule()


def make_event(service_name="TestSvc", service_path="", event_id=7045):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "service_name": service_name,
            "service_file_name": service_path,
            "computer": "WORKSTATION1",
        },
    }


@pytest.mark.asyncio
async def test_detects_powershell_service(rule, detection_context):
    event = make_event(service_path="cmd.exe /c powershell -enc ABC123")
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.mitre_technique == "T1543.003"
    assert result.severity in ("High", "Critical")


@pytest.mark.asyncio
async def test_detects_temp_path(rule, detection_context):
    event = make_event(service_path="C:\\temp\\malware.exe")
    result = await rule.evaluate(event, detection_context)
    assert result is not None


@pytest.mark.asyncio
async def test_multiple_indicators_higher_score(rule, detection_context):
    event_one = make_event(service_path="C:\\temp\\svc.exe")
    event_many = make_event(service_path="cmd.exe /c powershell -enc downloadstring C:\\temp\\payload")
    result_one = await rule.evaluate(event_one, detection_context)
    result_many = await rule.evaluate(event_many, detection_context)
    assert result_many.risk_score > result_one.risk_score


@pytest.mark.asyncio
async def test_ignores_benign_service(rule, detection_context):
    event = make_event(service_path="C:\\Windows\\System32\\svchost.exe -k netsvcs")
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_wrong_event_id(rule, detection_context):
    event = make_event(service_path="powershell.exe", event_id=4688)
    result = await rule.evaluate(event, detection_context)
    assert result is None
