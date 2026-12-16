# Refactored from PoC's detect_encoded_powershell() function.
# Improvements over PoC:
#   - Catches truncated parameters (-e, -en, -enc, not just -enc)
#   - Risk scoring based on suspicious flag count
#   - Detects pwsh.exe (PowerShell 7) not just powershell.exe

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext

class EncodedPowerShellRule(DetectionRule):

    @property
    def name(self):
        return "Encoded PowerShell Execution"

    @property
    def description(self):
        return "Detects PowerShell invoked with encoded commands"

    @property
    def event_types(self):
        return ["EventLog"]

    # Matches -e, -en, -enc, ..., -encodedcommand (PS accepts truncated params)
    _ENCODED_RE = re.compile(r"\s-e\w*\s", re.IGNORECASE)

    _SUSPICIOUS_FLAGS = [
        "-windowstyle hidden",
        "-noprofile",
        "-noninteractive",
        "-executionpolicy bypass",
        "-ep bypass",
        "-nop",
        "-w hidden",
        "-sta",
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})

        if details.get("event_id") != 4688:
            return None

        process_name = (details.get("process_name") or "").lower()
        command_line = (details.get("command_line") or "").lower()

        # Must be PowerShell (including pwsh.exe for PS7)
        if "powershell" not in process_name and "pwsh" not in process_name:
            return None

        # Must have encoded command flag
        if not self._ENCODED_RE.search(command_line):
            return None

        # Risk scoring: more suspicious flags = higher score
        flag_count = sum(1 for f in self._SUSPICIOUS_FLAGS if f in command_line)
        base_score = 60.0
        risk_score = min(base_score + (flag_count * 8.0), 95.0)
        severity = "Critical" if risk_score >= 80 else "High"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=risk_score,
            description=f"PowerShell with encoded command ({flag_count} suspicious flags)",
            mitre_tactic="Execution",
            mitre_technique="T1059.001",
            metadata={
                "process_name": details.get("process_name"),
                "command_line": details.get("command_line"),
                "user": details.get("user"),
                "computer": details.get("computer"),
                "suspicious_flags": flag_count,
            },
        )