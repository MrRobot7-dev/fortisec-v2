"""
Browser Credential Theft — fires when a process accesses well-known
browser credential stores via the command line, OR when FIM observes
read/copy of those files.

This is a pragmatic approximation. With the current telemetry we can't
see file READS — only modifications via FIM and process spawns via
4688. So the rule fires on:
  - 4688 commands that reference Chrome/Edge/Firefox Login Data
  - 4688 invocations of known credential-stealer binary names

T1555.003 — Credentials from Password Stores: Credentials from Web Browsers
"""

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class BrowserCredentialTheftRule(DetectionRule):

    @property
    def name(self):
        return "Browser Credential Theft Attempt"

    @property
    def description(self):
        return "Detects access patterns to browser credential stores"

    @property
    def event_types(self):
        return ["EventLog"]

    # Paths to common browser credential databases (lowercase)
    _BROWSER_PATHS = re.compile(
        r"\\google\\chrome\\user data\\.+\\login data|"
        r"\\microsoft\\edge\\user data\\.+\\login data|"
        r"\\mozilla\\firefox\\profiles\\.+\\(logins\.json|key[34]\.db|signons\.sqlite)|"
        r"\\opera software\\opera stable\\login data|"
        r"\\brave-browser\\user data\\.+\\login data",
        re.IGNORECASE,
    )

    # Known credential-stealer / dumper utility names
    _STEALER_NAMES = re.compile(
        r"\b(lazagne|webbrowserpassview|chromepass|browserpasswordrecovery|"
        r"firepwd|hackbrowserdata|sharpchrome|sharpdpapi)\b",
        re.IGNORECASE,
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        cmd_line = details.get("command_line") or ""
        process = (details.get("process_name") or "").lower()
        haystack = cmd_line + " " + process

        if self._STEALER_NAMES.search(haystack):
            return DetectionResult(
                rule_name=self.name,
                severity="Critical",
                risk_score=92.0,
                description=f"Known credential-stealer invoked: {cmd_line[:140]}",
                mitre_tactic="Credential Access",
                mitre_technique="T1555.003",
                metadata={
                    "command_line": cmd_line,
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                    "indicator": "stealer_name",
                },
            )

        if self._BROWSER_PATHS.search(cmd_line):
            return DetectionResult(
                rule_name=self.name,
                severity="High",
                risk_score=78.0,
                description=f"Process referenced browser credential store: {cmd_line[:140]}",
                mitre_tactic="Credential Access",
                mitre_technique="T1555.003",
                metadata={
                    "command_line": cmd_line,
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                    "indicator": "browser_path_reference",
                },
            )

        return None
