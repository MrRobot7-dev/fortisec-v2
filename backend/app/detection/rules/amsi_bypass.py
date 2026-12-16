"""
AMSI Bypass Attempt — DE-03

The Anti-Malware Scan Interface (AMSI) is Windows' hook that lets
defensive products inspect script content (PowerShell, VBScript, JScript)
before it executes. Attackers patch AMSI's in-process state to disable
that inspection — a near-mandatory prerequisite for in-memory .NET and
PowerShell payloads.

This rule fires on the literal strings used in published AMSI-bypass
one-liners. It does NOT try to detect novel bypass research — it catches
the copy-paste cases that 95% of real attackers use because they work.

T1562.001 — Impair Defenses: Disable or Modify Tools
"""
from __future__ import annotations

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.patterns import (
    AMSI_UTILS,
    AMSI_INIT_FAILED,
    AMSI_MARSHAL_COPY,
    AMSI_DLL,
    AMSI_BYPASS,
)
from app.detection.rules._lib.scoring import clamp, severity_from_score


class AMSIBypassRule(DetectionRule):

    @property
    def name(self) -> str:
        return "AMSI Bypass Attempt"

    @property
    def description(self) -> str:
        return "Detects AMSI bypass patterns in PowerShell command lines"

    @property
    def event_types(self) -> list[str]:
        return ["EventLog"]

    # Pattern → score contribution.
    # AMSI_UTILS / AMSI_INIT_FAILED / AMSI_MARSHAL_COPY are the "smoking-gun"
    # patterns; the remaining two are weaker signals on their own.
    _SCORED_PATTERNS = [
        (AMSI_UTILS,         30.0, "amsi_utils_reference"),
        (AMSI_INIT_FAILED,   30.0, "amsi_init_failed_set"),
        (AMSI_MARSHAL_COPY,  30.0, "marshal_copy_into_amsi"),
        (AMSI_DLL,           25.0, "amsi_dll_reference"),
        (AMSI_BYPASS,        25.0, "amsi_and_bypass_keyword"),
    ]
    _BASE_SCORE = 45.0

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = (details.get("process_name") or "").lower()
        if "powershell" not in process and "pwsh" not in process:
            return None

        cmd_line = details.get("command_line") or ""
        if not cmd_line:
            return None

        score = self._BASE_SCORE
        matched: list[str] = []
        for pattern, bonus, label in self._SCORED_PATTERNS:
            if pattern.search(cmd_line):
                score += bonus
                matched.append(label)

        if not matched:
            return None

        score = clamp(score)
        severity = severity_from_score(score)

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=(
                f"AMSI bypass pattern(s) detected in PowerShell: "
                f"{', '.join(matched)}"
            ),
            mitre_tactic="Defense Evasion",
            mitre_technique="T1562.001",
            metadata={
                "patterns_matched": matched,
                "command_line": cmd_line,
                "process_name": details.get("process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
