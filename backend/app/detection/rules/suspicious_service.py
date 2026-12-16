# NEW rule — detects suspicious service installations (Event 7045)

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext

class SuspiciousServiceRule(DetectionRule):

    @property
    def name(self):
        return "Suspicious Service Installation"

    @property
    def description(self):
        return "Detects services installed with suspicious command lines"

    @property
    def event_types(self):
        return ["EventLog"]

    _SUSPICIOUS_PATTERNS = [
        re.compile(r"powershell", re.IGNORECASE),
        re.compile(r"cmd\.exe.*/c", re.IGNORECASE),
        re.compile(r"\\temp\\", re.IGNORECASE),
        re.compile(r"\\appdata\\", re.IGNORECASE),
        re.compile(r"base64", re.IGNORECASE),
        re.compile(r"downloadstring", re.IGNORECASE),
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})

        if details.get("event_id") != 7045:
            return None

        service_path = details.get("service_file_name") or ""
        service_name = details.get("service_name") or ""

        matches = sum(
            1 for p in self._SUSPICIOUS_PATTERNS if p.search(service_path)
        )
        if matches == 0:
            return None

        score = 50.0 + (matches * 12.0)
        severity = "Critical" if score >= 80 else "High"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 95.0),
            description=f"Suspicious service '{service_name}' ({matches} indicators)",
            mitre_tactic="Persistence",
            mitre_technique="T1543.003",
            metadata={
                "service_name": service_name,
                "service_path": service_path,
                "suspicious_indicators": matches,
                "computer": details.get("computer"),
            },
        )