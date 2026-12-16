"""Tests for the OpenC2 ↔ FortiSec command translator."""

import uuid

import pytest

from app.services.openc2_translate import (
    OpenC2TranslationError,
    command_to_openc2,
    openc2_to_command_params,
)


class FakeCommand:
    def __init__(self, command_type: str, parameters: dict | None = None):
        self.id = uuid.uuid4()
        self.agent_id = uuid.uuid4()
        self.command_type = command_type
        self.parameters = parameters or {}


# --- outbound: Command → OpenC2 ------------------------------------------


def test_kill_process_to_openc2_hex_pid():
    cmd = FakeCommand("kill_process", {"pid": "0x1234"})
    msg = command_to_openc2(cmd)
    assert msg["action"] == "stop"
    assert msg["target"]["process"]["pid"] == 0x1234
    assert msg["openc2"] == "1.0"
    assert msg["actuator"]["endpoint"]["asset_id"] == str(cmd.agent_id)


def test_kill_process_to_openc2_decimal_pid():
    cmd = FakeCommand("kill_process", {"pid_decimal": 4660})
    msg = command_to_openc2(cmd)
    assert msg["target"]["process"]["pid"] == 4660


def test_quarantine_file_to_openc2():
    cmd = FakeCommand("quarantine_file", {"path": "C:\\evil.exe"})
    msg = command_to_openc2(cmd)
    assert msg["action"] == "contain"
    assert msg["target"]["file"]["path"] == "C:\\evil.exe"


def test_ping_to_openc2():
    cmd = FakeCommand("ping")
    msg = command_to_openc2(cmd)
    assert msg["action"] == "query"
    assert "device" in msg["target"]


def test_unknown_command_falls_back_to_generic():
    cmd = FakeCommand("custom_thing", {"foo": "bar"})
    msg = command_to_openc2(cmd)
    assert msg["action"] == "query"
    assert "x-fortisec-unknown" in msg["target"]


# --- inbound: OpenC2 → Command --------------------------------------------


AGENT_UUID = "11111111-1111-1111-1111-111111111111"


def test_openc2_stop_process_translates():
    msg = {
        "openc2": "1.0",
        "action": "stop",
        "target": {"process": {"pid": 9999}},
        "actuator": {"endpoint": {"asset_id": AGENT_UUID}},
    }
    out = openc2_to_command_params(msg)
    assert out["command_type"] == "kill_process"
    assert out["parameters"] == {"pid_decimal": 9999}
    assert out["agent_id"] == AGENT_UUID


def test_openc2_contain_file_translates():
    msg = {
        "action": "contain",
        "target": {"file": {"path": "C:\\Temp\\bad.dll"}},
        "actuator": {"endpoint": {"asset_id": AGENT_UUID}},
    }
    out = openc2_to_command_params(msg)
    assert out["command_type"] == "quarantine_file"
    assert out["parameters"]["path"] == "C:\\Temp\\bad.dll"
    assert out["agent_id"] == AGENT_UUID


def test_openc2_query_device_translates_to_ping():
    msg = {
        "action": "query",
        "target": {"device": {}},
        "actuator": {"endpoint": {"asset_id": AGENT_UUID}},
    }
    out = openc2_to_command_params(msg)
    assert out["command_type"] == "ping"


def test_openc2_missing_pid_raises():
    msg = {
        "action": "stop",
        "target": {"process": {}},  # no pid
        "actuator": {"endpoint": {"asset_id": AGENT_UUID}},
    }
    with pytest.raises(OpenC2TranslationError):
        openc2_to_command_params(msg)


def test_openc2_unsupported_combination_raises():
    msg = {
        "action": "deny",
        "target": {"ipv4_net": {"value": "1.0.0.0/8"}},
    }
    with pytest.raises(OpenC2TranslationError):
        openc2_to_command_params(msg)


def test_openc2_non_dict_payload_raises():
    with pytest.raises(OpenC2TranslationError):
        openc2_to_command_params("not a dict")  # type: ignore[arg-type]


def test_openc2_pid_must_be_integer():
    msg = {
        "action": "stop",
        "target": {"process": {"pid": "not-a-number"}},
        "actuator": {"endpoint": {"asset_id": AGENT_UUID}},
    }
    with pytest.raises(OpenC2TranslationError):
        openc2_to_command_params(msg)
