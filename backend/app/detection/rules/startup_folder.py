"""
Startup Folder Modification — detects new files created in user/system Startup folders.

Operates on FIM events (not EventLog). Any executable or script dropped
into Startup is auto-launched at next logon.

T1547.009 — Boot or Logon Autostart Execution: Shortcut Modification
(also covers Startup Folder persistence — same MITRE family)
"""

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class StartupFolderModificationRule(DetectionRule):

    @property
    def name(self):
        return "Startup Folder Modification"

    @property
    def description(self):
        return "Detects file creation/modification in Windows Startup directories"

    @property
    def event_types(self):
        return ["FIM"]

    _STARTUP_PATH = re.compile(
        r"\\(start menu|programs)\\startup\\|"
        r"\\microsoft\\windows\\start menu\\programs\\startup\\",
        re.IGNORECASE,
    )

    _EXEC_EXT = re.compile(
        r"\.(exe|dll|lnk|bat|cmd|vbs|js|ps1|hta|scr)$",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        action = details.get("action") or ""
        path = details.get("file_path") or ""

        if action not in ("created", "modified"):
            return None

        if not self._STARTUP_PATH.search(path):
            return None

        score = 60.0
        if self._EXEC_EXT.search(path):
            score += 20.0

        severity = "Critical" if score >= 85 else "High" if score >= 65 else "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 90.0),
            description=f"File {action} in Startup folder: {path}",
            mitre_tactic="Persistence",
            mitre_technique="T1547.009",
            metadata={
                "file_path": path,
                "action": action,
                "sha256": details.get("sha256"),
                "computer": details.get("computer"),
            },
        )
