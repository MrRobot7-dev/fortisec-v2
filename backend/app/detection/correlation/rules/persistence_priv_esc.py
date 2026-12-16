"""
Persistence + Privilege Escalation — establishing long-term, elevated
foothold.

An attacker who has both
  (a) created a persistence mechanism (registry Run, scheduled task,
      service install, startup folder, IFEO hijack) AND
  (b) elevated privileges (UAC bypass, token manipulation, group
      promotion)
within 20 minutes is performing the canonical post-compromise
hardening sequence. Each side alone has benign explanations; the
combination essentially never does.

Order is not enforced: either may precede the other within the window.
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


class PersistencePrivEscChain(CorrelationRule):

    @property
    def name(self) -> str:
        return "persistence_priv_esc_chain"

    @property
    def description(self) -> str:
        return "Persistence creation co-occurring with privilege escalation on the same agent within 20 minutes"

    _WINDOW = datetime.timedelta(minutes=20)
    _PERSISTENCE_TACTIC = "Persistence"
    _PRIVESC_TACTIC = "Privilege Escalation"

    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        persistence = [
            i for i in incidents if (i.mitre_tactic or "") == self._PERSISTENCE_TACTIC
        ]
        privesc = [
            i for i in incidents if (i.mitre_tactic or "") == self._PRIVESC_TACTIC
        ]
        if not persistence or not privesc:
            return None

        # Choose the closest-in-time pair within the window.
        best = None
        for p in persistence:
            for e in privesc:
                gap = abs((e.first_seen - p.first_seen).total_seconds())
                if datetime.timedelta(seconds=gap) > self._WINDOW:
                    continue
                if best is None or gap < best[0]:
                    best = (gap, p, e)

        if best is None:
            return None

        gap, pers, escal = best
        techniques = sorted({
            t for t in (pers.mitre_technique, escal.mitre_technique) if t
        })

        return ChainResult(
            rule_name=self.name,
            chain_name="Persistence + Privilege Escalation",
            severity="Critical",
            risk_score=93.0,
            description=(
                f"Persistence ({pers.rule_name}) and privilege escalation "
                f"({escal.rule_name}) within {int(gap)}s — full post-exploit hardening"
            ),
            mitre_tactics=["Persistence", "Privilege Escalation"],
            mitre_techniques=techniques,
            contributing_incident_ids=[pers.id, escal.id],
            contributing_roles=["persistence", "elevation"],
            metadata={
                "persistence_rule": pers.rule_name,
                "privesc_rule": escal.rule_name,
                "elapsed_seconds": int(gap),
                "window_minutes": 20,
            },
        )
