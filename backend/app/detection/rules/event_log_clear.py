"""
Event Log Clearing — fires on Event 1102 (audit log was cleared) or
on detection of `wevtutil cl` / Clear-EventLog patterns via 4688.

Clearing security/system logs is a near-universal late-stage attacker
behavior, used to remove evidence after privilege escalation.

T1070.001 — Indicator Removal: Clear Windows Event Logs
"""

import os
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.redis_keys import ransomware_precursor_key


class EventLogClearingRule(DetectionRule):

    @property
    def name(self):
        return "Event Log Clearing"

    @property
    def description(self):
        return "Detects Windows event-log clearing attempts"

    @property
    def event_types(self):
        return ["EventLog"]

    _CLEAR_PATTERNS = [
        re.compile(r"\bwevtutil(?:\.exe)?\s+cl\b", re.IGNORECASE),
        re.compile(r"\bclear-eventlog\b", re.IGNORECASE),
        re.compile(r"\bClear-WinEvent\b", re.IGNORECASE),
    ]

    _COMPOSITE_TTL_SECONDS = 300

    async def _emit_precursor(self, context: DetectionContext) -> None:
        """Best-effort SADD into the IMPACT-01 composite. Swallow Redis
        errors so cache outages never suppress the single-event detection."""
        try:
            redis = context.redis_client
            key = ransomware_precursor_key(context.agent_id)
            await redis.sadd(key, "event_log_cleared")
            await redis.expire(key, self._COMPOSITE_TTL_SECONDS)
        except Exception:
            pass

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        eid = details.get("event_id")

        # Path 1: native event 1102
        if eid == 1102:
            await self._emit_precursor(context)
            return DetectionResult(
                rule_name=self.name,
                severity="Critical",
                risk_score=90.0,
                description="Audit log was cleared (Event 1102)",
                mitre_tactic="Defense Evasion",
                mitre_technique="T1070.001",
                metadata={
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                    "source": "Event 1102",
                },
            )

        # Path 2: detect attempt via 4688
        if eid == 4688:
            cmd_line = details.get("command_line") or ""
            for p in self._CLEAR_PATTERNS:
                if p.search(cmd_line):
                    await self._emit_precursor(context)
                    return DetectionResult(
                        rule_name=self.name,
                        severity="High",
                        risk_score=80.0,
                        description=f"Event log clearing attempt: {cmd_line[:140]}",
                        mitre_tactic="Defense Evasion",
                        mitre_technique="T1070.001",
                        metadata={
                            "command_line": cmd_line,
                            "user": details.get("user"),
                            "computer": details.get("computer"),
                            "source": "Event 4688",
                        },
                    )

        return None
