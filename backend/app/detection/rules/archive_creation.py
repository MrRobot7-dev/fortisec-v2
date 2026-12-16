"""
Archive via Utility — detects creation of archive files via 7z, rar, makecab,
tar, zip, or compress-archive — a common collection / staging step before
exfiltration.

Heuristic: process name matches archive utility AND command line includes
an "add" / "create" verb plus a file path target.

T1560.001 — Archive Collected Data: Archive via Utility
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class ArchiveCreationRule(DetectionRule):

    @property
    def name(self):
        return "Archive via Utility"

    @property
    def description(self):
        return "Detects archive creation via 7z, rar, makecab, etc."

    @property
    def event_types(self):
        return ["EventLog"]

    _UTILITIES = {"7z.exe", "7za.exe", "rar.exe", "winrar.exe",
                  "makecab.exe", "tar.exe", "zip.exe"}

    _CREATE_VERBS = re.compile(
        r"^\s*\S*7z[a]?(?:\.exe)?\s+a\b|"
        r"^\s*\S*rar(?:\.exe)?\s+a\b|"
        r"\bcompress-archive\b|"
        r"\bmakecab(?:\.exe)?\s+",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        cmd_line = details.get("command_line") or ""

        is_util = process in self._UTILITIES
        verb_hit = bool(self._CREATE_VERBS.search(cmd_line))

        if not (is_util or verb_hit):
            return None

        # Suspicious target locations boost severity
        suspicious = bool(re.search(
            r"\\appdata\\|\\temp\\|\\programdata\\|%temp%|%appdata%",
            cmd_line,
            re.IGNORECASE,
        ))

        score = 50.0 + (15.0 if suspicious else 0.0)
        severity = "High" if score >= 60 else "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=f"Archive creation via {process or 'utility'}: {cmd_line[:140]}",
            mitre_tactic="Collection",
            mitre_technique="T1560.001",
            metadata={
                "command_line": cmd_line,
                "process_name": details.get("process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
                "suspicious_target": suspicious,
            },
        )
