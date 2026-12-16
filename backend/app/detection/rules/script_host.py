"""
Script Host Execution — detects wscript/cscript running .vbs/.js/.wsf scripts.

Common in initial-access malware that ships an Office doc whose macro
spawns wscript.exe to fetch and execute a downloader.

T1059.005 — Visual Basic
T1059.007 — JavaScript (when .js executed via wscript)
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class ScriptHostExecutionRule(DetectionRule):

    @property
    def name(self):
        return "Script Host Execution"

    @property
    def description(self):
        return "Detects wscript/cscript executing scripts (.vbs/.js/.wsf/.wsh)"

    @property
    def event_types(self):
        return ["EventLog"]

    _SCRIPT_HOSTS = {"wscript.exe", "cscript.exe"}
    _SCRIPT_EXT = re.compile(r"\.(vbs|vbe|js|jse|wsf|wsh)\b", re.IGNORECASE)
    _NETWORK_HINT = re.compile(r"http[s]?://|\\\\[^\s]+\\", re.IGNORECASE)

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        if process not in self._SCRIPT_HOSTS:
            return None

        cmd_line = details.get("command_line") or ""
        match = self._SCRIPT_EXT.search(cmd_line)
        if not match:
            return None

        ext = match.group(1).lower()
        score = 55.0

        # Determine MITRE technique
        if ext.startswith("j"):
            technique = "T1059.007"
        else:
            technique = "T1059.005"

        # Network indicator — bigger jump in severity
        if self._NETWORK_HINT.search(cmd_line):
            score += 20.0

        severity = "Critical" if score >= 80 else "High" if score >= 60 else "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 90.0),
            description=f"{process} executed .{ext} script: {cmd_line[:120]}",
            mitre_tactic="Execution",
            mitre_technique=technique,
            metadata={
                "script_host": process,
                "script_extension": ext,
                "command_line": cmd_line,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
