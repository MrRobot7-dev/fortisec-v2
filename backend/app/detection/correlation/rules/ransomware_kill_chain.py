"""
Ransomware Kill Chain — IMPACT-01 composite preceded by a credential-
access or lateral-movement event.

Phase 3 introduced ``Ransomware Precursor Composite Alert`` which fires
on its own when two distinct ransomware precursors stack. This
correlation rule stitches that composite together with the
**preceding** access vector — brute force, credential dump, or RDP
login — so the chain view tells the full attack story end-to-end.

When this rule fires, the analyst sees one card containing every
incident from "how they got in" through "how they encrypted things".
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


class RansomwareKillChain(CorrelationRule):

    @property
    def name(self) -> str:
        return "ransomware_kill_chain"

    @property
    def description(self) -> str:
        return "Ransomware Precursor Composite preceded by an access-stage incident on the same agent"

    _WINDOW = datetime.timedelta(minutes=60)
    _COMPOSITE_RULE = "Ransomware Precursor Composite Alert"
    _ACCESS_TECHNIQUES = {
        "T1110", "T1110.001", "T1110.003",  # brute force
        "T1003.001", "T1003.002", "T1003.006",  # credential dump
        "T1021.001", "T1021.002",  # remote logon
        "T1569.002",  # PsExec service exec
    }

    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        composites = [i for i in incidents if i.rule_name == self._COMPOSITE_RULE]
        if not composites:
            return None

        access = [
            i for i in incidents if (i.mitre_technique or "") in self._ACCESS_TECHNIQUES
        ]
        if not access:
            return None

        comp = max(composites, key=lambda i: i.last_seen)

        # Find the earliest access-stage incident that precedes the
        # composite within the window — that gives the chain its longest
        # plausible reach.
        preceding = [
            a for a in access
            if a.first_seen <= comp.first_seen
            and (comp.first_seen - a.first_seen) <= self._WINDOW
        ]
        if not preceding:
            return None

        earliest = min(preceding, key=lambda i: i.first_seen)

        elapsed = int((comp.first_seen - earliest.first_seen).total_seconds())

        return ChainResult(
            rule_name=self.name,
            chain_name="Ransomware Kill Chain",
            severity="Critical",
            risk_score=95.0,
            description=(
                f"Ransomware precursor composite preceded by "
                f"'{earliest.rule_name}' {elapsed}s earlier — full chain reconstructed"
            ),
            mitre_tactics=sorted(set(
                t for t in (earliest.mitre_tactic, comp.mitre_tactic) if t
            )) or ["Impact"],
            mitre_techniques=sorted(set(
                t for t in (earliest.mitre_technique, comp.mitre_technique) if t
            )),
            contributing_incident_ids=[earliest.id, comp.id],
            contributing_roles=["initial_access", "impact_composite"],
            metadata={
                "access_rule": earliest.rule_name,
                "composite_rule": comp.rule_name,
                "elapsed_seconds": elapsed,
                "window_minutes": 60,
            },
        )
