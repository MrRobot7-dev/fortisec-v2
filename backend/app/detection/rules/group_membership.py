"""
Group Membership Modification — fires on Event 4732 (member added to group)
and on `net localgroup ... /add` patterns via 4688.

Adding a user to Administrators / Backup Operators / Remote Desktop Users
is a classic privilege-escalation step.

T1098 — Account Manipulation
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class GroupMembershipModificationRule(DetectionRule):

    @property
    def name(self):
        return "Group Membership Modified"

    @property
    def description(self):
        return "Detects user added to a privileged local group"

    @property
    def event_types(self):
        return ["EventLog"]

    _PRIVILEGED_GROUPS = {
        "administrators", "backup operators", "remote desktop users",
        "domain admins", "enterprise admins", "schema admins",
        "remote management users", "power users",
    }

    _NET_GROUP_ADD = re.compile(
        r"\bnet(?:\.exe)?\s+(localgroup|group)\b.*\b/add\b",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        eid = details.get("event_id")

        # Path 1: 4732 — native event
        if eid == 4732:
            target_group = (details.get("target_group")
                            or details.get("target_user_name") or "").lower()
            severity = "Critical" if target_group in self._PRIVILEGED_GROUPS else "High"
            score = 80.0 if severity == "Critical" else 60.0

            return DetectionResult(
                rule_name=self.name,
                severity=severity,
                risk_score=score,
                description=f"Added member to group '{target_group}'",
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1098",
                metadata={
                    "target_group": target_group,
                    "added_member": details.get("added_member"),
                    "performed_by": details.get("user"),
                    "computer": details.get("computer"),
                    "source": "Event 4732",
                },
            )

        # Path 2: net.exe localgroup ... /add
        if eid == 4688:
            process = ntpath.basename((details.get("process_name") or "")).lower()
            cmd_line = details.get("command_line") or ""
            if process in ("net.exe", "net1.exe") and self._NET_GROUP_ADD.search(cmd_line):
                # Heuristic — was a privileged group named?
                lower_cmd = cmd_line.lower()
                hit_priv = any(g in lower_cmd for g in self._PRIVILEGED_GROUPS)
                severity = "Critical" if hit_priv else "High"
                score = 85.0 if hit_priv else 60.0

                return DetectionResult(
                    rule_name=self.name,
                    severity=severity,
                    risk_score=score,
                    description=f"net.exe used to add to group: {cmd_line[:140]}",
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1098",
                    metadata={
                        "command_line": cmd_line,
                        "user": details.get("user"),
                        "computer": details.get("computer"),
                        "privileged_group_named": hit_priv,
                        "source": "Event 4688",
                    },
                )

        return None
