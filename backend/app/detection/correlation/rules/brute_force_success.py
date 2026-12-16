"""
Brute Force → Successful Logon — the classic credential-stuffing
landing pattern.

A run of failed logons (T1110.x) followed by an interactive RDP / RDS
logon (T1021.001) from the same general region of activity, within
10 minutes, means the attacker has guessed a working credential and
is now using it.

Severity:
    Critical — the attacker is INSIDE the box.

This rule produces a chain even though each individual incident may
have been triaged as informational, because the **combination** is
qualitatively different from either alone.
"""
from __future__ import annotations

import datetime
from typing import Sequence

from app.db.models import Incident
from app.detection.correlation.base import (
    ChainResult,
    CorrelationContext,
    CorrelationRule,
)


class BruteForceSuccessChain(CorrelationRule):

    @property
    def name(self) -> str:
        return "brute_force_success_chain"

    @property
    def description(self) -> str:
        return "Failed-logon brute force followed by a successful RDP login on the same agent within 10 minutes"

    _WINDOW = datetime.timedelta(minutes=10)
    _BRUTE_TECHNIQUES = {"T1110", "T1110.001", "T1110.003"}
    _SUCCESS_TECHNIQUES = {"T1021.001"}

    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        brutes = [i for i in incidents if (i.mitre_technique or "") in self._BRUTE_TECHNIQUES]
        if not brutes:
            return None

        successes = [
            i for i in incidents if (i.mitre_technique or "") in self._SUCCESS_TECHNIQUES
        ]
        if not successes:
            return None

        # Find a brute that precedes a success within the window.
        for brute in brutes:
            for success in successes:
                if success.first_seen < brute.first_seen:
                    continue
                if success.first_seen - brute.last_seen > self._WINDOW:
                    continue

                return ChainResult(
                    rule_name=self.name,
                    chain_name="Brute Force → Successful Logon",
                    severity="Critical",
                    risk_score=95.0,
                    description=(
                        f"Brute-force activity ({brute.event_count} failed logon "
                        f"events) followed by a successful RDP login "
                        f"({int((success.first_seen - brute.last_seen).total_seconds())}s later)"
                    ),
                    mitre_tactics=["Credential Access", "Lateral Movement"],
                    mitre_techniques=[brute.mitre_technique, success.mitre_technique],
                    contributing_incident_ids=[brute.id, success.id],
                    contributing_roles=["precursor", "trigger"],
                    metadata={
                        "brute_force_rule": brute.rule_name,
                        "success_rule": success.rule_name,
                        "elapsed_seconds": int(
                            (success.first_seen - brute.last_seen).total_seconds()
                        ),
                        "window_minutes": 10,
                    },
                )

        return None
