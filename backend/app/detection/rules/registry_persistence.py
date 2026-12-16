# NEW rule — detects registry Run key modifications for persistence (Event 13/4657)

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class RegistryPersistenceRule(DetectionRule):

    @property
    def name(self):
        return "Registry Persistence Detected"

    @property
    def description(self):
        return "Detects modifications to registry Run/RunOnce keys used for persistence"

    @property
    def event_types(self):
        return ["EventLog"]

    # Registry paths commonly abused for persistence
    _PERSISTENCE_KEYS = [
        re.compile(r"\\CurrentVersion\\Run\b", re.IGNORECASE),
        re.compile(r"\\CurrentVersion\\RunOnce\b", re.IGNORECASE),
        re.compile(r"\\CurrentVersion\\RunServices\b", re.IGNORECASE),
        re.compile(r"\\CurrentVersion\\Explorer\\Shell Folders", re.IGNORECASE),
        re.compile(r"\\CurrentVersion\\Winlogon\\Shell", re.IGNORECASE),
        re.compile(r"\\CurrentVersion\\Winlogon\\Userinit", re.IGNORECASE),
    ]

    # Suspicious value patterns in the data written
    _SUSPICIOUS_VALUES = [
        re.compile(r"powershell", re.IGNORECASE),
        re.compile(r"cmd\.exe.*/c", re.IGNORECASE),
        re.compile(r"\\temp\\", re.IGNORECASE),
        re.compile(r"\\appdata\\", re.IGNORECASE),
        re.compile(r"mshta", re.IGNORECASE),
        re.compile(r"wscript", re.IGNORECASE),
        re.compile(r"cscript", re.IGNORECASE),
        re.compile(r"base64", re.IGNORECASE),
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})

        # Event 13 (Sysmon registry value set) or 4657 (registry audit)
        event_id = details.get("event_id")
        if event_id not in (13, 4657):
            return None

        target_key = details.get("target_object") or details.get("object_name") or ""

        # Check if the modified key is a known persistence location
        if not any(p.search(target_key) for p in self._PERSISTENCE_KEYS):
            return None

        # Score based on suspicious value content
        value_data = details.get("details") or details.get("new_value") or ""
        suspicious_count = sum(
            1 for p in self._SUSPICIOUS_VALUES if p.search(value_data)
        )

        score = 55.0 + (suspicious_count * 10.0)
        severity = "Critical" if score >= 80 else "High" if score >= 65 else "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 95.0),
            description=f"Registry persistence via Run key ({suspicious_count} suspicious indicators)",
            mitre_tactic="Persistence",
            mitre_technique="T1547.001",
            metadata={
                "target_key": target_key,
                "value_data": value_data,
                "suspicious_indicators": suspicious_count,
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
