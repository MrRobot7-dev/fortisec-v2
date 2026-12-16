"""
Local Account Creation — fires on Event 4720 (account created)
or on `net user /add` invocations seen via 4688.

T1136.001 — Create Account: Local Account
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class LocalAccountCreationRule(DetectionRule):

    @property
    def name(self):
        return "Local Account Created"

    @property
    def description(self):
        return "Detects creation of a new local user account (Event 4720 or net.exe)"

    @property
    def event_types(self):
        return ["EventLog"]

    _NET_USER_ADD = re.compile(r"\bnet(?:\.exe)?\s+user\b.*\b/add\b", re.IGNORECASE)

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        eid = details.get("event_id")

        # Path 1: native audit event
        if eid == 4720:
            created = details.get("created_user") or details.get("target_user_name")
            return DetectionResult(
                rule_name=self.name,
                severity="High",
                risk_score=70.0,
                description=f"New local account created: {created}",
                mitre_tactic="Persistence",
                mitre_technique="T1136.001",
                metadata={
                    "created_user": created,
                    "created_by": details.get("user"),
                    "computer": details.get("computer"),
                    "source": "Event 4720",
                },
            )

        # Path 2: detect via net.exe command line
        if eid == 4688:
            process = ntpath.basename((details.get("process_name") or "")).lower()
            cmd_line = details.get("command_line") or ""
            if process in ("net.exe", "net1.exe") and self._NET_USER_ADD.search(cmd_line):
                return DetectionResult(
                    rule_name=self.name,
                    severity="High",
                    risk_score=65.0,
                    description=f"net.exe used to add a user: {cmd_line[:140]}",
                    mitre_tactic="Persistence",
                    mitre_technique="T1136.001",
                    metadata={
                        "command_line": cmd_line,
                        "user": details.get("user"),
                        "computer": details.get("computer"),
                        "source": "Event 4688",
                    },
                )

        return None
