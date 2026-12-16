"""
Service Stop — detects sc/net stop targeting service-availability impact.

Different from "Disable Security Tools" — this rule fires on stops of
business-impacting services (databases, backup agents, business apps),
which is a classic ransomware pre-encryption step to free file locks.

T1489 — Service Stop
"""

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class ServiceStopRule(DetectionRule):

    @property
    def name(self):
        return "Service Stop (Impact)"

    @property
    def description(self):
        return "Detects stopping of services to free file locks (ransomware precursor)"

    @property
    def event_types(self):
        return ["EventLog"]

    _STOP_VERBS = re.compile(
        r"\bsc(?:\.exe)?\s+stop\b|"
        r"\bnet(?:\.exe)?\s+stop\b|"
        r"\bstop-service\b|"
        r"\btaskkill(?:\.exe)?[^\n]+\b/im\b",
        re.IGNORECASE,
    )

    # High-impact targets (databases, backup, virtualisation, common business apps)
    _IMPACTFUL_SERVICES = re.compile(
        r"\b("
        # Databases
        r"mssqlserver|sqlserveragent|mysql|mariadb|postgresql|oracleservice|"
        # Backup / replication
        r"veeamtransport|veeamdeploymentsvc|backupexec|acronis|"
        # Virtualisation
        r"vmms|hvhost|vmware|"
        # Office / productivity
        r"sqlwriter|msexchange|msdtsserver|"
        # Common business apps
        r"quickbooks|sage|tally|"
        # Spooler — used in many demos as a safe stop target
        r"spooler"
        r")\b",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        cmd_line = details.get("command_line") or ""

        if not self._STOP_VERBS.search(cmd_line):
            return None
        if not self._IMPACTFUL_SERVICES.search(cmd_line):
            return None

        return DetectionResult(
            rule_name=self.name,
            severity="High",
            risk_score=72.0,
            description=f"Service stop targeting impactful service: {cmd_line[:140]}",
            mitre_tactic="Impact",
            mitre_technique="T1489",
            metadata={
                "command_line": cmd_line,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
