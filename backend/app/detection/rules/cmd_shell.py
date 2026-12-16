"""
Cmd Shell Execution — detects suspicious cmd.exe invocations on Event 4688.

Targets common attacker patterns:
  cmd /c <cmd>  — non-interactive command execution
  cmd /k <cmd>  — keep open after command
  Multi-pipe / chained commands

T1059.003 — Command and Scripting Interpreter: Windows Command Shell
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class CmdShellExecutionRule(DetectionRule):

    @property
    def name(self):
        return "Cmd Shell Execution"

    @property
    def description(self):
        return "Detects cmd.exe invocations with suspicious argument patterns"

    @property
    def event_types(self):
        return ["EventLog"]

    # Patterns that hint at automated / non-interactive abuse
    _SUSPICIOUS_PATTERNS = [
        re.compile(r"\bcmd(?:\.exe)?\s+/c\b", re.IGNORECASE),
        re.compile(r"\bcmd(?:\.exe)?\s+/k\b", re.IGNORECASE),
        re.compile(r"\bcmd(?:\.exe)?\s+/r\b", re.IGNORECASE),
        re.compile(r"&&", re.IGNORECASE),  # chained commands
        re.compile(r"\|\s*cmd", re.IGNORECASE),
    ]

    # Patterns that indicate this isn't just an analyst typing
    _AUTOMATED_HINTS = [
        re.compile(r"\bpowershell\b", re.IGNORECASE),
        re.compile(r"\bcurl\b|\bwget\b|\bcertutil\b", re.IGNORECASE),
        re.compile(r"\bbase64\b|-enc(?:odedcommand)?\b", re.IGNORECASE),
        re.compile(r"http[s]?://", re.IGNORECASE),
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        if process != "cmd.exe":
            return None

        cmd_line = details.get("command_line") or ""
        if not any(p.search(cmd_line) for p in self._SUSPICIOUS_PATTERNS):
            return None

        score = 35.0
        for p in self._AUTOMATED_HINTS:
            if p.search(cmd_line):
                score += 15.0

        severity = "High" if score >= 65 else "Medium" if score >= 40 else "Low"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 85.0),
            description=f"cmd.exe invoked with automation flags: {cmd_line[:120]}",
            mitre_tactic="Execution",
            mitre_technique="T1059.003",
            metadata={
                "command_line": cmd_line,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
