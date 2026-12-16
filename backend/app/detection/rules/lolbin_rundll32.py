"""
LOLBin: rundll32.exe — detects script-via-rundll32 abuse.

rundll32 is meant to invoke exported DLL functions. Attackers abuse:
  rundll32 javascript:"..\\mshtml,RunHTMLApplication ";...   — Detrahere
  rundll32 url.dll,OpenURL http://...                        — payload fetch
  rundll32 advpack.dll,LaunchINFSection ...                  — INF abuse
  rundll32 with non-DLL extensions or dynamic args            — heuristic

T1218.011 — System Binary Proxy Execution: Rundll32
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class LOLBinRundll32Rule(DetectionRule):

    @property
    def name(self):
        return "LOLBin: rundll32.exe Abuse"

    @property
    def description(self):
        return "Detects rundll32 invoking inline script or known LOLBaS DLLs"

    @property
    def event_types(self):
        return ["EventLog"]

    _HIGH_RISK = re.compile(
        r"javascript:|vbscript:|"
        r"url\.dll\s*,\s*openurl\b|"
        r"advpack\.dll\s*,\s*launchinfsection\b|"
        r"setupapi\.dll\s*,\s*installhinfsection\b|"
        r"shell32\.dll\s*,\s*shellexec_rundll\b|"
        r"\\\\[^\s]+\\",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        if process != "rundll32.exe":
            return None

        cmd_line = details.get("command_line") or ""
        if not self._HIGH_RISK.search(cmd_line):
            return None

        return DetectionResult(
            rule_name=self.name,
            severity="High",
            risk_score=80.0,
            description=f"rundll32 with script/LOLBaS payload: {cmd_line[:140]}",
            mitre_tactic="Defense Evasion",
            mitre_technique="T1218.011",
            metadata={
                "command_line": cmd_line,
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
