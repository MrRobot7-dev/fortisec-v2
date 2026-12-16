"""
Recon → Lateral Movement — the post-exploit pivot pattern.

After landing, attackers run discovery commands (whoami, net user,
nltest, etc.) to orient. Within 15 minutes they typically use RDP,
PsExec, or WMI to move to the next host. The combination is far more
suspicious than either action alone — admins do discovery; attackers
do discovery *then* pivot.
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


class ReconLateralChain(CorrelationRule):

    @property
    def name(self) -> str:
        return "recon_lateral_chain"

    @property
    def description(self) -> str:
        return "Reconnaissance commands followed by RDP/PsExec/WMI lateral movement within 15 minutes"

    _WINDOW = datetime.timedelta(minutes=15)
    _RECON_TACTIC = "Discovery"
    _LATERAL_TACTIC = "Lateral Movement"

    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        recons = [i for i in incidents if (i.mitre_tactic or "") == self._RECON_TACTIC]
        if not recons:
            return None

        laterals = [
            i for i in incidents if (i.mitre_tactic or "") == self._LATERAL_TACTIC
        ]
        if not laterals:
            return None

        for recon in recons:
            for lateral in laterals:
                if lateral.first_seen < recon.first_seen:
                    continue
                if lateral.first_seen - recon.last_seen > self._WINDOW:
                    continue

                # Severity escalates to Critical because reaching this state
                # almost always means the attacker has working credentials.
                severity = "Critical"
                techniques = sorted({
                    t for t in (recon.mitre_technique, lateral.mitre_technique) if t
                })

                return ChainResult(
                    rule_name=self.name,
                    chain_name="Recon → Lateral Movement",
                    severity=severity,
                    risk_score=92.0,
                    description=(
                        f"Discovery activity ({recon.rule_name}) followed by "
                        f"lateral movement ({lateral.rule_name}) "
                        f"{int((lateral.first_seen - recon.last_seen).total_seconds())}s later"
                    ),
                    mitre_tactics=["Discovery", "Lateral Movement"],
                    mitre_techniques=techniques,
                    contributing_incident_ids=[recon.id, lateral.id],
                    contributing_roles=["precursor", "trigger"],
                    metadata={
                        "recon_rule": recon.rule_name,
                        "lateral_rule": lateral.rule_name,
                        "elapsed_seconds": int(
                            (lateral.first_seen - recon.last_seen).total_seconds()
                        ),
                        "window_minutes": 15,
                    },
                )

        return None
