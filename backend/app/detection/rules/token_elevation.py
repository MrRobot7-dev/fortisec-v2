# NEW rule — detects privilege escalation via Event 4672

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext

class TokenElevationRule(DetectionRule):

    @property
    def name(self):
        return "Token Elevation Detected"

    @property
    def description(self):
        return "Detects processes assigned dangerous privileges (Event 4672)"

    @property
    def event_types(self):
        return ["EventLog"]

    DANGEROUS_PRIVILEGES = {
        "SeDebugPrivilege",
        "SeTcbPrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeLoadDriverPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
    }

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})

        if details.get("event_id") != 4672:
            return None

        raw_privs = details.get("privileges") or ""
        privileges = {p.strip() for p in raw_privs.split(",") if p.strip()}

        dangerous = privileges & self.DANGEROUS_PRIVILEGES
        if not dangerous:
            return None

        score = 40.0 + (len(dangerous) * 10.0)
        severity = "High" if score >= 70 else "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 90.0),
            description=f"Elevated privileges: {', '.join(sorted(dangerous))}",
            mitre_tactic="Defense Evasion",
            mitre_technique="T1134",
            metadata={
                "user": details.get("user"),
                "privileges": sorted(dangerous),
                "computer": details.get("computer"),
            },
        )
    
    