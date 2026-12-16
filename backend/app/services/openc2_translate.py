"""
OpenC2 v1.0 translation — bridges FortiSec response commands to the
OASIS OpenC2 Language specification.

Two directions:

  outbound:  FortiSec ``Command`` row     →  OpenC2 message (JSON)
  inbound:   OpenC2 message (JSON)        →  FortiSec command params

Mapping table (FortiSec ↔ OpenC2):

  kill_process     ↔  { "action": "stop",     "target": { "process": { "pid": N } } }
  quarantine_file  ↔  { "action": "contain",  "target": { "file": { "path": "..." } } }
  ping             ↔  { "action": "query",    "target": { "device": {} }, "args": {"profile":"ping"} }

OpenC2 v1.0 is a minimal request envelope — we do not implement the
full OpenC2-over-HTTPS transport spec (Section 4 of the language). The
endpoints accept and produce JSON; transport is plain HTTPS via the
existing FastAPI app.
"""
from __future__ import annotations

import uuid
from typing import Any


SUPPORTED_FORTISEC_TYPES = {"kill_process", "quarantine_file", "ping"}


# ---------------------------------------------------------------------------
# Outbound: FortiSec Command → OpenC2 message
# ---------------------------------------------------------------------------

def command_to_openc2(cmd) -> dict[str, Any]:
    """Render a FortiSec ``Command`` ORM row as an OpenC2 v1.0 message dict."""
    params = cmd.parameters or {}
    command_type = cmd.command_type

    if command_type == "kill_process":
        pid_decimal = params.get("pid_decimal")
        pid_value = pid_decimal
        if pid_value is None:
            pid_hex = params.get("pid")
            if isinstance(pid_hex, str) and pid_hex.startswith("0x"):
                try:
                    pid_value = int(pid_hex, 16)
                except ValueError:
                    pid_value = None
        return _envelope(
            cmd_id=str(cmd.id),
            action="stop",
            target={"process": {"pid": pid_value} if pid_value is not None else {}},
            args=None,
            actuator={"endpoint": {"asset_id": str(cmd.agent_id)}},
        )

    if command_type == "quarantine_file":
        path = params.get("path") or params.get("file_path")
        return _envelope(
            cmd_id=str(cmd.id),
            action="contain",
            target={"file": {"path": path} if path else {}},
            args=None,
            actuator={"endpoint": {"asset_id": str(cmd.agent_id)}},
        )

    if command_type == "ping":
        return _envelope(
            cmd_id=str(cmd.id),
            action="query",
            target={"device": {}},
            args={"response_requested": "complete"},
            actuator={"endpoint": {"asset_id": str(cmd.agent_id)}},
        )

    # Unknown command type — produce a generic envelope so callers can
    # still log it. Mark explicitly with a custom field.
    return _envelope(
        cmd_id=str(cmd.id),
        action="query",
        target={"x-fortisec-unknown": command_type},
        args=None,
        actuator={"endpoint": {"asset_id": str(cmd.agent_id)}},
    )


def _envelope(cmd_id: str, action: str, target: dict, args: dict | None,
              actuator: dict | None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "openc2": "1.0",
        "id": cmd_id,
        "action": action,
        "target": target,
    }
    if args:
        body["args"] = args
    if actuator:
        body["actuator"] = actuator
    return body


# ---------------------------------------------------------------------------
# Inbound: OpenC2 message → FortiSec command params
# ---------------------------------------------------------------------------

class OpenC2TranslationError(ValueError):
    """Raised when an incoming OpenC2 message cannot be mapped to a
    FortiSec command (unsupported action/target combination, missing
    required fields, malformed JSON shape)."""


def openc2_to_command_params(msg: dict[str, Any]) -> dict[str, Any]:
    """Translate an OpenC2 v1.0 message into the parameters needed to
    create a FortiSec ``Command``.

    Returns a dict::

        {
            "command_type":  "kill_process" | "quarantine_file" | "ping",
            "parameters":    { ... }
            "agent_id":      <str>  (extracted from actuator if present)
        }

    Raises :class:`OpenC2TranslationError` on unsupported messages.
    """
    if not isinstance(msg, dict):
        raise OpenC2TranslationError("OpenC2 message must be a JSON object")

    action = msg.get("action")
    target = msg.get("target") or {}
    actuator = msg.get("actuator") or {}

    if not isinstance(target, dict):
        raise OpenC2TranslationError("`target` must be an object")

    # Agent identification (best-effort)
    agent_id = None
    endpoint = actuator.get("endpoint")
    if isinstance(endpoint, dict):
        agent_id = endpoint.get("asset_id") or endpoint.get("device_id")

    # --- stop process ---
    if action == "stop" and "process" in target:
        proc = target["process"] or {}
        pid = proc.get("pid")
        if pid is None:
            raise OpenC2TranslationError("`stop process` requires target.process.pid")
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            raise OpenC2TranslationError("target.process.pid must be an integer")
        return {
            "command_type": "kill_process",
            "parameters": {"pid_decimal": pid_int},
            "agent_id": agent_id,
        }

    # --- contain file ---
    if action == "contain" and "file" in target:
        f = target["file"] or {}
        path = f.get("path")
        if not path:
            raise OpenC2TranslationError("`contain file` requires target.file.path")
        return {
            "command_type": "quarantine_file",
            "parameters": {"path": str(path)},
            "agent_id": agent_id,
        }

    # --- query device (ping) ---
    if action == "query" and "device" in target:
        return {
            "command_type": "ping",
            "parameters": {},
            "agent_id": agent_id,
        }

    raise OpenC2TranslationError(
        f"Unsupported OpenC2 action/target combination: action={action!r} target={list(target.keys())}"
    )
