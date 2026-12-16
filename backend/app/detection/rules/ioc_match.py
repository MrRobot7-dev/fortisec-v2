"""
IOC Match — fires when any field in an event matches a known indicator.

Scans the event's details dict for known field names that might carry
hashes, IPs, or domains, and checks each against the IOC cache.
First match wins. Severity comes from the IOC record itself.

Auto-discovered by app.detection.registry.
"""

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.services.ioc_service import match as ioc_match, record_hit
from app.db.database import AsyncSessionLocal
from app.db.models import IOC
from sqlalchemy import select

# Field-name → IOC type mapping. Extend here as new collectors emit new fields.
#
# Sysmon-specific fields covered:
#   Event 1, 7, 23 → "sha256", "md5"  (split out from Sysmon's "Hashes" by agent)
#   Event 3        → "destination_ip", "destination_domain", "source_ip"
#   Event 22       → "query_name" / "domain", "resolved_ip"
HASH_FIELDS = ("sha256", "sha-256", "hash", "file_hash", "md5")
IP_FIELDS = (
    "source_ip", "destination_ip", "ip_address",
    "target_ip", "remote_ip", "src_ip", "dst_ip",
    "resolved_ip",  # Sysmon Event 22 first-resolved IPv4
)
DOMAIN_FIELDS = (
    "domain", "target_domain", "destination_domain",
    "host", "hostname_target",
    "query_name",  # Sysmon Event 22 (DNS query)
)


class IOCMatchRule(DetectionRule):

    @property
    def name(self):
        return "Threat Intel IOC Match"

    @property
    def description(self):
        return "Matches event fields against the IOC database"

    @property
    def event_types(self):
        # Empty list = scan every event type (FIM, EventLog, etc.)
        return []

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details") or {}

        # Walk known field names and check each against the cache
        for field in HASH_FIELDS:
            v = details.get(field)
            if not v or not isinstance(v, str):
                continue
            v = v.lower()
            # Distinguish md5 (32 hex) from sha256 (64 hex) by length
            if len(v) == 32 and await ioc_match("md5", v):
                return await self._build_result(event, "md5", v, field)
            if len(v) == 64 and await ioc_match("sha256", v):
                return await self._build_result(event, "sha256", v, field)

        for field in IP_FIELDS:
            v = details.get(field)
            if not v or not isinstance(v, str):
                continue
            if await ioc_match("ip", v):
                return await self._build_result(event, "ip", v.lower(), field)

        for field in DOMAIN_FIELDS:
            v = details.get(field)
            if not v or not isinstance(v, str):
                continue
            if await ioc_match("domain", v):
                return await self._build_result(event, "domain", v.lower(), field)

        return None

    async def _build_result(self, event: dict, ioc_type: str, value: str, field: str) -> DetectionResult:
        """Construct a DetectionResult from a matched IOC.
        Pulls full IOC record from DB (rare path — only on hit) for severity + source."""
        async with AsyncSessionLocal() as db:
            row = (await db.execute(
                select(IOC).where(IOC.ioc_type == ioc_type, IOC.value == value)
            )).scalar_one_or_none()

            if row is None:
                # Cache out of sync with DB — rare. Fall back to a safe default.
                severity = "High"
                source = "unknown"
                description = None
            else:
                severity = row.severity
                source = row.source
                description = row.description
                # Best-effort hit count update
                await record_hit(ioc_type, value, db)

        score_map = {"Critical": 90.0, "High": 75.0, "Medium": 55.0, "Low": 35.0}
        score = score_map.get(severity, 75.0)

        # Pick a tactic/technique based on IOC type
        if ioc_type in ("ip", "domain"):
            mitre_tactic = "Command and Control"
            mitre_technique = "T1071"
        else:
            mitre_tactic = "Defense Evasion"
            mitre_technique = "T1027"

        details = event.get("details") or {}

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=f"IOC match: {ioc_type}={value} (source: {source})",
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
            metadata={
                "ioc_type": ioc_type,
                "ioc_value": value,
                "ioc_source": source,
                "ioc_description": description,
                "matched_field": field,
                "process_name": details.get("process_name"),
                "user": details.get("subject_user_name") or details.get("user"),
                "computer": details.get("computer"),
                "file_path": details.get("file_path"),
            },
        )
