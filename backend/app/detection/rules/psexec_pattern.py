"""
PsExec Lateral Movement Pattern — LM-01

PsExec (and its derivatives PsExec64, PAExec) is the canonical Windows
lateral-movement tool: it copies a service binary (``PSEXESVC.exe``) to
the target's ``ADMIN$`` share, registers it as a service, and uses that
service to spawn a shell or arbitrary process. It is the technique most
ransomware crews use to move from beach-head to domain-wide deployment.

We detect this from two sides simultaneously — whichever the agent is
running on, one side will fire.

TARGET SIDE (higher confidence):
    parent_process_name == PSEXESVC.exe
    Any child = the attacker landed on this host. Base 82, +10 if child
    is a shell.

SOURCE SIDE (lower confidence):
    process_name in {psexec, psexec64, paexec}
    Base 72, +10 if the command line references a UNC target ``\\host``,
    +8 if ``/s`` (run as SYSTEM on remote), +5 if ``/h`` (hide window).

T1021.002 — Remote Services: SMB/Windows Admin Shares
T1569.002 — System Services: Service Execution
"""
from __future__ import annotations

import ntpath

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.lolbins import LATERAL_TOOLS, SHELLS
from app.detection.rules._lib.scoring import clamp, severity_from_score


class PsExecPatternRule(DetectionRule):

    @property
    def name(self) -> str:
        return "PsExec Lateral Movement"

    @property
    def description(self) -> str:
        return "Detects PsExec usage on either the source or target host"

    @property
    def event_types(self) -> list[str]:
        return ["EventLog"]

    _TARGET_PARENT = "psexesvc.exe"

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        parent = ntpath.basename((details.get("parent_process_name") or "")).lower()
        child = ntpath.basename((details.get("process_name") or "")).lower()
        cmd_line = details.get("command_line") or ""

        if parent == self._TARGET_PARENT:
            return self._target_side(parent, child, cmd_line, details)

        if child in LATERAL_TOOLS and child != self._TARGET_PARENT:
            return self._source_side(child, cmd_line, details)

        return None

    # --- target side: we are the host being lateraled INTO --------------

    def _target_side(self, parent: str, child: str, cmd_line: str,
                     details: dict) -> DetectionResult:
        score = 82.0
        if child in SHELLS:
            score += 10.0
        score = clamp(score)
        # Force Critical whenever a shell descends from PSEXESVC.
        severity = "Critical" if score >= 85.0 else severity_from_score(score)
        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=(
                f"PsExec service ({parent}) spawned '{child}' — "
                "incoming lateral movement"
            ),
            mitre_tactic="Lateral Movement",
            mitre_technique="T1569.002",
            metadata={
                "side": "target",
                "parent_process": parent,
                "child_process": child,
                "command_line": cmd_line,
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )

    # --- source side: a PsExec-family tool was launched here ------------

    def _source_side(self, process: str, cmd_line: str,
                     details: dict) -> DetectionResult:
        score = 72.0
        cmd_lower = cmd_line.lower()

        if r"\\" in cmd_line:                              # UNC target host
            score += 10.0
        if " /s " in cmd_lower or " -s " in cmd_lower:     # run as SYSTEM
            score += 8.0
        if " /h " in cmd_lower or " -h " in cmd_lower:     # hidden window
            score += 5.0
        # `/accepteula` alone isn't suspicious — don't score on it.

        score = clamp(score)
        severity = severity_from_score(score)

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=f"PsExec-family tool '{process}' executed (source side)",
            mitre_tactic="Lateral Movement",
            mitre_technique="T1021.002",
            metadata={
                "side": "source",
                "process": process,
                "command_line": cmd_line,
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
