"""
Disable Security Tools — detects taskkill / sc stop / Set-MpPreference patterns
targeting common AV / EDR / security tooling.

T1562.001 — Impair Defenses: Disable or Modify Tools
"""

import os
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.redis_keys import ransomware_precursor_key


class DisableSecurityToolsRule(DetectionRule):

    @property
    def name(self):
        return "Security Tool Disabled"

    @property
    def description(self):
        return "Detects attempts to stop/kill/disable AV or EDR processes/services"

    @property
    def event_types(self):
        return ["EventLog"]

    # Process names commonly belonging to AV / EDR / monitoring tools
    _SEC_PROCESSES = re.compile(
        r"\b("
        r"msmpeng|msmpsvc|securityhealthservice|"
        r"sense|sensorservice|wdnisvc|"
        r"crowdstrike|csagent|csfalconservice|"
        r"sentinelone|sentinelagent|"
        r"carbonblack|cbdefense|"
        r"sophos|sophosfs|"
        r"mcshield|mcafee|"
        r"avp|avast|avg|kaspersky|"
        r"symantec|smcgui|"
        r"trendmicro|tmlistener|tmccsf|"
        r"windefend|wuauserv"
        r")",
        re.IGNORECASE,
    )

    _ATTACK_VERBS = re.compile(
        r"\btaskkill\b|\bsc(?:\.exe)?\s+(stop|delete|config)\b|"
        r"\bnet(?:\.exe)?\s+stop\b|\bstop-service\b|"
        r"\bset-mppreference\b|\bdisablerealtimemonitoring\b",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        cmd_line = details.get("command_line") or ""

        if not self._ATTACK_VERBS.search(cmd_line):
            return None

        if not self._SEC_PROCESSES.search(cmd_line):
            return None

        # Contribute to IMPACT-01 composite. Best-effort.
        try:
            redis = context.redis_client
            key = ransomware_precursor_key(context.agent_id)
            await redis.sadd(key, "security_tool_killed")
            await redis.expire(key, 300)
        except Exception:
            pass

        return DetectionResult(
            rule_name=self.name,
            severity="Critical",
            risk_score=88.0,
            description=f"Attempt to disable security tooling: {cmd_line[:140]}",
            mitre_tactic="Defense Evasion",
            mitre_technique="T1562.001",
            metadata={
                "command_line": cmd_line,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
