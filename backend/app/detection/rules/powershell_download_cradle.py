"""
PowerShell Download Cradle — EX-06

A "download cradle" is the PowerShell idiom attackers use to fetch a
remote payload and execute it in memory without touching disk. Seven
distinct cradle patterns are reliable across the kill-chain:

    PS_DOWNLOAD_IEX        IEX + (iwr | invoke-webrequest | wget | curl)
    PS_DOWNLOAD_STRING     invoke-expression + downloadstring
    PS_WEBCLIENT_DOWN      net.webclient + downloadfile/downloadstring
    PS_BITS_TRANSFER       start-bitstransfer / bitstransfer
    PS_REFLECTION_LOAD     [system.reflection.assembly]::load
    PS_ADD_TYPE            add-type -assemblyname
    PS_B64_CONVERT         [convert]::frombase64string

Each match adds to a base score of 50; severity is derived from the
final score so a single weak signal (e.g. just ``Add-Type``) lands
Medium while a full stager (``IEX (iwr ...)`` + base-64) lands
Critical.

This rule does NOT overlap with the legacy `encoded_powershell.py`,
which only fires on the ``-EncodedCommand`` flag — many real cradles
do not use that flag and would slip past without this rule.

T1059.001 — Command and Scripting Interpreter: PowerShell
T1105     — Ingress Tool Transfer
"""
from __future__ import annotations

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.patterns import (
    PS_DOWNLOAD_IEX,
    PS_DOWNLOAD_STRING,
    PS_WEBCLIENT_DOWN,
    PS_BITS_TRANSFER,
    PS_REFLECTION_LOAD,
    PS_ADD_TYPE,
    PS_B64_CONVERT,
)
from app.detection.rules._lib.scoring import clamp, severity_from_score


class PowerShellDownloadCradleRule(DetectionRule):

    @property
    def name(self) -> str:
        return "PowerShell Download Cradle"

    @property
    def description(self) -> str:
        return "Detects PowerShell idioms used to fetch remote payloads in memory"

    @property
    def event_types(self) -> list[str]:
        return ["EventLog"]

    _BASE_SCORE = 50.0

    # (compiled_pattern, score_bonus, short_label)
    _PATTERN_TABLE = [
        (PS_DOWNLOAD_IEX,     25.0, "iex_webrequest"),
        (PS_DOWNLOAD_STRING,  25.0, "invoke_expression_downloadstring"),
        (PS_WEBCLIENT_DOWN,   20.0, "net_webclient_download"),
        (PS_REFLECTION_LOAD,  20.0, "reflection_assembly_load"),
        (PS_BITS_TRANSFER,    15.0, "bits_transfer"),
        (PS_ADD_TYPE,         12.0, "add_type_assembly"),
        (PS_B64_CONVERT,      10.0, "base64_decode"),
    ]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = (details.get("process_name") or "").lower()
        if "powershell" not in process and "pwsh" not in process:
            return None

        cmd_line = details.get("command_line") or ""
        if not cmd_line:
            return None

        score = self._BASE_SCORE
        matched: list[str] = []
        for pattern, bonus, label in self._PATTERN_TABLE:
            if pattern.search(cmd_line):
                score += bonus
                matched.append(label)

        if not matched:
            return None

        score = clamp(score)
        severity = severity_from_score(score)

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=(
                f"PowerShell download-cradle pattern(s): "
                f"{', '.join(matched)}"
            ),
            mitre_tactic="Execution",
            mitre_technique="T1059.001",
            metadata={
                "patterns_matched": matched,
                "command_line": cmd_line,
                "process_name": details.get("process_name"),
                "parent_process": details.get("parent_process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
