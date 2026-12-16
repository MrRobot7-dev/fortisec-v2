"""
Mimikatz Credential Theft Keywords — CRED-02

Mimikatz is the most-deployed credential-theft tool in real-world
intrusions. The keyword patterns it leaves in a command line — module
names like ``sekurlsa::logonpasswords`` or ``lsadump::dcsync`` — are
specific enough that any production sighting effectively confirms an
active attack.

A subset of commands is so unambiguous that they bypass the additive
scoring entirely and force Critical with a fixed risk score:

    lsadump::dcsync       — full domain credential extraction
    kerberos::golden      — Golden Ticket forgery
    kerberos::silver      — Silver Ticket forgery
    kerberos::ptt         — Pass-the-Ticket

Other matches accumulate +15 per pattern atop a base of 40 and the rule
forces severity to Critical whenever it fires at all (any Mimikatz
keyword in production = active attack).

Defensive note: the older ``lsass_dump.py`` rule used to grep for the
same keywords. That rule has been narrowed to actual dump-method
patterns (comsvcs / procdump / FIM .dmp) so the two rules no longer
double-fire on a single ``sekurlsa::`` sighting.

T1003.001 — OS Credential Dumping: LSASS Memory
T1003.006 — OS Credential Dumping: DCSync         (lsadump::dcsync)
T1558.001 — Steal/Forge Kerberos: Golden Ticket   (kerberos::golden)
T1558.002 — Steal/Forge Kerberos: Silver Ticket   (kerberos::silver)
T1550.003 — Use Alt Auth: Pass the Ticket         (kerberos::ptt)
"""
from __future__ import annotations

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.patterns import (
    MIMIKATZ_PATTERNS,
    MIMIKATZ_CRITICAL_OVERRIDES,
)
from app.detection.rules._lib.scoring import clamp


# Tactic lookup for the Critical-override techniques.
_TACTIC_FOR_MITRE = {
    "T1003.006": "Credential Access",
    "T1558.001": "Credential Access",
    "T1558.002": "Credential Access",
    "T1550.003": "Defense Evasion",
}


class MimikatzKeywordsRule(DetectionRule):

    @property
    def name(self) -> str:
        return "Mimikatz Credential Theft Keywords"

    @property
    def description(self) -> str:
        return "Detects Mimikatz command-line keywords in process creation events"

    @property
    def event_types(self) -> list[str]:
        return ["EventLog"]

    _BASE_SCORE = 40.0
    _PER_MATCH_BONUS = 15.0

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        cmd_line = details.get("command_line") or ""
        if not cmd_line:
            return None

        matched_labels: list[str] = []
        for label, pattern in MIMIKATZ_PATTERNS:
            if pattern.search(cmd_line):
                matched_labels.append(label)

        if not matched_labels:
            return None

        # Critical-override path: any high-impact technique wins outright.
        for label in matched_labels:
            override = MIMIKATZ_CRITICAL_OVERRIDES.get(label)
            if override is None:
                continue
            mitre, score = override
            return DetectionResult(
                rule_name=self.name,
                severity="Critical",
                risk_score=score,
                description=(
                    f"Mimikatz high-impact command: {label}"
                ),
                mitre_tactic=_TACTIC_FOR_MITRE.get(mitre, "Credential Access"),
                mitre_technique=mitre,
                metadata={
                    "matched_pattern": label,
                    "all_matched_patterns": matched_labels,
                    "command_line": cmd_line,
                    "process_name": details.get("process_name"),
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                    "override": "critical_technique_force",
                },
            )

        # Generic Mimikatz keyword path — additive scoring, but Mimikatz
        # in production is always Critical so floor severity at Critical
        # whenever the rule fires.
        score = clamp(self._BASE_SCORE + self._PER_MATCH_BONUS * len(matched_labels))
        if score < 85.0:
            score = 85.0  # any Mimikatz sighting = active attack

        return DetectionResult(
            rule_name=self.name,
            severity="Critical",
            risk_score=score,
            description=(
                f"Mimikatz keyword(s) in command line: "
                f"{', '.join(matched_labels[:5])}"
            ),
            mitre_tactic="Credential Access",
            mitre_technique="T1003.001",
            metadata={
                "matched_patterns": matched_labels,
                "command_line": cmd_line,
                "process_name": details.get("process_name"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
