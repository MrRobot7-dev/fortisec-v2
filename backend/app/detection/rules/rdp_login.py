"""
RDP Login — fires on Event 4624 with LogonType=10 (RemoteInteractive).

The agent's eventlog collector keeps only LogonType=10 4624 events;
all others are dropped at source. So this rule fires on every visible
4624.

T1021.001 — Remote Services: Remote Desktop Protocol
"""

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class RDPLoginRule(DetectionRule):

    @property
    def name(self):
        return "RDP Login Detected"

    @property
    def description(self):
        return "Detects successful RDP logon (Event 4624 LogonType=10)"

    @property
    def event_types(self):
        return ["EventLog"]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4624:
            return None

        # Belt-and-braces — agent already filters to type 10
        logon_type = str(details.get("logon_type") or "")
        if logon_type != "10":
            return None

        user = details.get("user") or details.get("target_user_name")
        source_ip = details.get("source_ip") or details.get("ip_address")

        return DetectionResult(
            rule_name=self.name,
            severity="Medium",
            risk_score=50.0,
            description=f"RDP login by '{user}' from {source_ip}",
            mitre_tactic="Lateral Movement",
            mitre_technique="T1021.001",
            metadata={
                "user": user,
                "source_ip": source_ip,
                "computer": details.get("computer"),
                "logon_type": logon_type,
            },
        )
