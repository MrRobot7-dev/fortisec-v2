"""
LOLBin: mshta.exe — detects abuse of the Microsoft HTML Application host.

mshta is a signed Microsoft binary that executes .hta (HTML Application)
files containing arbitrary script. Heavily abused for proxied script
execution and remote payload fetching.

Patterns:
  mshta http://...           — directly executes remote HTA
  mshta vbscript:close()     — inline VBS execution
  mshta javascript:...       — inline JS

T1218.005 — System Binary Proxy Execution: Mshta
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class LOLBinMshtaRule(DetectionRule):

    @property
    def name(self):
        return "LOLBin: mshta.exe Abuse"

    @property
    def description(self):
        return "Detects mshta.exe with remote URLs or inline script payloads"

    @property
    def event_types(self):
        return ["EventLog"]

    _HIGH_RISK = re.compile(
        r"http[s]?://|vbscript:|javascript:|\\\\[^\s]+\\",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        if process != "mshta.exe":
            return None

        cmd_line = details.get("command_line") or ""
        if not self._HIGH_RISK.search(cmd_line):
            return None

        return DetectionResult(
            rule_name=self.name,
            severity="High",
            risk_score=78.0,
            description=f"mshta.exe with remote/inline payload: {cmd_line[:140]}",
            mitre_tactic="Defense Evasion",
            mitre_technique="T1218.005",
            metadata={
                "command_line": cmd_line,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
