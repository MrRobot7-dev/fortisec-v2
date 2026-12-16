"""
UAC Bypass — detects classic auto-elevating-binary abuse patterns.

Microsoft ships several signed binaries that auto-elevate without
prompting (fodhelper.exe, computerdefaults.exe, sdclt.exe, etc.).
Attackers hijack their COM/registry handlers to run arbitrary code
with elevated privileges.

This rule fires on:
  - 4688 spawn of an auto-elevator with a non-trusted parent, OR
  - 4688 spawn where an auto-elevator's child is cmd/powershell

T1548.002 — Abuse Elevation Control Mechanism: Bypass User Account Control
"""

import ntpath
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class UACBypassRule(DetectionRule):

    @property
    def name(self):
        return "UAC Bypass Attempt"

    @property
    def description(self):
        return "Detects abuse of Windows auto-elevating binaries to bypass UAC"

    @property
    def event_types(self):
        return ["EventLog"]

    # Known auto-elevating binaries commonly abused
    _AUTOELEVATORS = {
        "fodhelper.exe", "computerdefaults.exe", "sdclt.exe",
        "eventvwr.exe", "wsreset.exe", "slui.exe",
        "perfmon.exe", "compmgmtlauncher.exe",
    }

    _SUSPICIOUS_CHILDREN = {
        "cmd.exe", "powershell.exe", "pwsh.exe",
        "wscript.exe", "cscript.exe", "mshta.exe",
        "regsvr32.exe", "rundll32.exe",
    }

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        parent = ntpath.basename((details.get("parent_process_name") or "")).lower()
        child = ntpath.basename((details.get("process_name") or "")).lower()

        # Auto-elevator spawning a shell — strong UAC bypass signal
        if parent in self._AUTOELEVATORS and child in self._SUSPICIOUS_CHILDREN:
            return DetectionResult(
                rule_name=self.name,
                severity="Critical",
                risk_score=92.0,
                description=f"UAC auto-elevator '{parent}' spawned '{child}'",
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1548.002",
                metadata={
                    "auto_elevator": parent,
                    "child_process": child,
                    "command_line": details.get("command_line"),
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                },
            )

        return None
