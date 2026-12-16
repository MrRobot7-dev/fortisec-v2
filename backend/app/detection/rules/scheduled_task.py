"""
Scheduled Task Creation — detects schtasks.exe creating new tasks.

Heavy in persistence playbooks: attackers commonly schedule a task
that runs every X minutes to re-establish presence after reboot.

T1053.005 — Scheduled Task/Job: Scheduled Task
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class ScheduledTaskCreationRule(DetectionRule):

    @property
    def name(self):
        return "Scheduled Task Created"

    @property
    def description(self):
        return "Detects schtasks.exe creating a new scheduled task"

    @property
    def event_types(self):
        return ["EventLog"]

    _CREATE_FLAGS = re.compile(r"\b/create\b|\b/c(reate)?\b", re.IGNORECASE)
    _SUSPICIOUS_TR = [
        re.compile(r"powershell", re.IGNORECASE),
        re.compile(r"cmd\.exe", re.IGNORECASE),
        re.compile(r"-enc", re.IGNORECASE),
        re.compile(r"http[s]?://", re.IGNORECASE),
        re.compile(r"\\appdata\\|\\temp\\|\\programdata\\", re.IGNORECASE),
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        if process != "schtasks.exe":
            return None

        cmd_line = details.get("command_line") or ""
        if not self._CREATE_FLAGS.search(cmd_line):
            return None

        score = 50.0
        suspicious_count = sum(1 for p in self._SUSPICIOUS_TR if p.search(cmd_line))
        score += suspicious_count * 12.0

        severity = "Critical" if score >= 85 else "High" if score >= 65 else "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 95.0),
            description=f"Scheduled task creation: {cmd_line[:140]}",
            mitre_tactic="Execution",
            mitre_technique="T1053.005",
            metadata={
                "command_line": cmd_line,
                "suspicious_indicators": suspicious_count,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
