"""
Ingress Tool Transfer — detects download/transfer of payloads onto the host.

Watches for:
  curl/wget downloading executables
  certutil -urlcache / -decode (LOLBaS download)
  bitsadmin /transfer
  PowerShell DownloadString / DownloadFile / Invoke-WebRequest

T1105 — Ingress Tool Transfer
"""

import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class IngressToolTransferRule(DetectionRule):

    @property
    def name(self):
        return "Ingress Tool Transfer"

    @property
    def description(self):
        return "Detects payload download via LOLBins / curl / PowerShell"

    @property
    def event_types(self):
        return ["EventLog"]

    _PATTERNS = [
        re.compile(r"\bcertutil(?:\.exe)?[^\n]+\b(-urlcache|-decode)\b", re.IGNORECASE),
        re.compile(r"\bbitsadmin(?:\.exe)?[^\n]+\b/transfer\b", re.IGNORECASE),
        re.compile(r"\bcurl(?:\.exe)?[^\n]+http[s]?://", re.IGNORECASE),
        re.compile(r"\bwget(?:\.exe)?[^\n]+http[s]?://", re.IGNORECASE),
        re.compile(r"\bdownloadstring\b|\bdownloadfile\b|\binvoke-webrequest\b|\biwr\b", re.IGNORECASE),
        re.compile(r"\bnew-object\s+net\.webclient\b", re.IGNORECASE),
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        cmd_line = details.get("command_line") or ""
        for p in self._PATTERNS:
            if p.search(cmd_line):
                # Encoded marker → escalate
                encoded = "-enc" in cmd_line.lower() or "-encodedcommand" in cmd_line.lower()
                score = 65.0 + (15.0 if encoded else 0.0)
                severity = "Critical" if score >= 80 else "High"

                return DetectionResult(
                    rule_name=self.name,
                    severity=severity,
                    risk_score=min(score, 90.0),
                    description=f"Payload download attempt: {cmd_line[:140]}",
                    mitre_tactic="Command and Control",
                    mitre_technique="T1105",
                    metadata={
                        "command_line": cmd_line,
                        "encoded": encoded,
                        "parent_process": details.get("parent_process_name"),
                        "user": details.get("user"),
                        "computer": details.get("computer"),
                    },
                )

        return None
