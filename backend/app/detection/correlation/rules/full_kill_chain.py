"""
Full Kill Chain — 5+ distinct MITRE tactics on a single agent within
the correlation window.

This is the "we have lost the host" alert. When five or more tactics
have fired on the same machine in 60 minutes, the attacker is not
exploring — they are executing a full playbook. Even if none of the
individual incidents is Critical, the breadth of tactics is.

We deliberately use *tactic* count rather than *technique* count.
Breadth across kill-chain stages matters more than depth within one
stage; six PowerShell execution events on one machine is noisy but
not necessarily campaign-grade.
"""
from __future__ import annotations

from typing import Sequence

from app.db.models import Incident
from app.detection.correlation.base import (
    ChainResult,
    CorrelationContext,
    CorrelationRule,
)


class FullKillChainDetector(CorrelationRule):

    @property
    def name(self) -> str:
        return "full_kill_chain_detector"

    @property
    def description(self) -> str:
        return "Five or more distinct MITRE tactics on a single agent within the correlation window"

    _MIN_TACTICS = 5

    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        # Group by tactic so we know which incidents to link.
        by_tactic: dict[str, list[Incident]] = {}
        for inc in incidents:
            tactic = inc.mitre_tactic
            if not tactic:
                continue
            by_tactic.setdefault(tactic, []).append(inc)

        if len(by_tactic) < self._MIN_TACTICS:
            return None

        # Link one representative incident per tactic so the analyst can
        # jump straight to one entry point in each kill-chain stage.
        contributing_ids = []
        roles = []
        techniques: set[str] = set()
        for tactic, group in by_tactic.items():
            # Earliest incident is the most informative entry point.
            primary = min(group, key=lambda i: i.first_seen)
            contributing_ids.append(primary.id)
            roles.append(f"tactic:{tactic}")
            if primary.mitre_technique:
                techniques.add(primary.mitre_technique)

        return ChainResult(
            rule_name=self.name,
            chain_name=f"Full Kill Chain ({len(by_tactic)} tactics)",
            severity="Critical",
            risk_score=95.0,
            description=(
                f"{len(by_tactic)} distinct MITRE tactics observed on this "
                f"agent — full attack playbook in motion"
            ),
            mitre_tactics=sorted(by_tactic.keys()),
            mitre_techniques=sorted(techniques),
            contributing_incident_ids=contributing_ids,
            contributing_roles=roles,
            metadata={
                "tactic_count": len(by_tactic),
                "incident_count": len(incidents),
                "tactics": sorted(by_tactic.keys()),
            },
        )
