"""
IFEO (Image File Execution Options) Injection — registry-based persistence.

A "Debugger" value under
  HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>
causes Windows to launch the named debugger instead of the original
executable. Classic persistence + execution-hijack technique.

T1546.012 — Event Triggered Execution: IFEO Injection
"""

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class IFEOHijackRule(DetectionRule):

    @property
    def name(self):
        return "IFEO Hijack Detected"

    @property
    def description(self):
        return "Detects modification of Image File Execution Options registry keys"

    @property
    def event_types(self):
        return ["EventLog"]

    _IFEO_PATH = re.compile(
        r"\\Image File Execution Options\\[^\\]+\\Debugger\b|"
        r"\\SilentProcessExit\\[^\\]+\\MonitorProcess\b",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        eid = details.get("event_id")

        if eid not in (13, 4657):
            return None

        target = details.get("target_object") or details.get("object_name") or ""
        if not self._IFEO_PATH.search(target):
            return None

        return DetectionResult(
            rule_name=self.name,
            severity="Critical",
            risk_score=88.0,
            description=f"IFEO/SilentProcessExit hijack: {target}",
            mitre_tactic="Persistence",
            mitre_technique="T1546.012",
            metadata={
                "target_object": target,
                "new_value": details.get("new_value") or details.get("details"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
