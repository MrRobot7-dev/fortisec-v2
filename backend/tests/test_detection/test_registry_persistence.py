"""Tests for the Registry Persistence detection rule."""

import pytest
from app.detection.rules.registry_persistence import RegistryPersistenceRule


@pytest.fixture
def rule():
    return RegistryPersistenceRule()


def make_event(target_object="", new_value="", event_id=13):
    return {
        "event_type": "EventLog",
        "details": {
            "event_id": event_id,
            "target_object": target_object,
            "new_value": new_value,
            "user": "TestUser",
            "computer": "WORKSTATION1",
        },
    }


@pytest.mark.asyncio
async def test_detects_run_key_modification(rule, detection_context):
    event = make_event(
        target_object="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\EvilApp",
        new_value="C:\\temp\\malware.exe",
    )
    result = await rule.evaluate(event, detection_context)
    assert result is not None
    assert result.mitre_technique == "T1547.001"
    assert result.mitre_tactic == "Persistence"


@pytest.mark.asyncio
async def test_detects_runonce_key(rule, detection_context):
    event = make_event(
        target_object="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Setup",
        new_value="powershell -enc SQBFAFgA",
    )
    result = await rule.evaluate(event, detection_context)
    assert result is not None


@pytest.mark.asyncio
async def test_suspicious_value_increases_score(rule, detection_context):
    event_benign = make_event(
        target_object="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\App",
        new_value="C:\\Program Files\\App\\app.exe",
    )
    event_suspicious = make_event(
        target_object="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\App",
        new_value="powershell -enc base64 C:\\temp\\payload.exe",
    )
    result_benign = await rule.evaluate(event_benign, detection_context)
    result_suspicious = await rule.evaluate(event_suspicious, detection_context)
    assert result_suspicious.risk_score > result_benign.risk_score


@pytest.mark.asyncio
async def test_detects_winlogon_shell(rule, detection_context):
    event = make_event(
        target_object="HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell",
        new_value="explorer.exe, C:\\temp\\backdoor.exe",
    )
    result = await rule.evaluate(event, detection_context)
    assert result is not None


@pytest.mark.asyncio
async def test_ignores_non_persistence_key(rule, detection_context):
    event = make_event(
        target_object="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App",
        new_value="C:\\Program Files\\App\\uninstall.exe",
    )
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_ignores_wrong_event_id(rule, detection_context):
    event = make_event(
        target_object="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil",
        new_value="malware.exe",
        event_id=4688,
    )
    result = await rule.evaluate(event, detection_context)
    assert result is None


@pytest.mark.asyncio
async def test_handles_event_4657(rule, detection_context):
    """Should also detect via Windows audit event 4657."""
    event = make_event(event_id=4657)
    event["details"]["object_name"] = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Test"
    event["details"]["new_value"] = "C:\\temp\\malware.exe"
    result = await rule.evaluate(event, detection_context)
    assert result is not None
