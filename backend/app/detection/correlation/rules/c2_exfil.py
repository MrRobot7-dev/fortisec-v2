"""
C2 / Ingress → Collection — staged exfiltration pattern.

A network-tier signal (IOC match on outbound IP/domain, or an ingress
tool transfer such as ``certutil -urlcache``) followed within 20
minutes by an archive-creation event (``7z``, ``rar``, ``tar``,
``Compress-Archive``) is the textbook data-staging-before-exfil
sequence.

We do NOT fire on archive creation alone — many users zip files
legitimately. We do NOT fire on a single IOC hit alone — that already
has its own incident. The chain pairs them.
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


class C2ExfilChain(CorrelationRule):

    @property
    def name(self) -> str:
        return "c2_exfil_chain"

    @property
    def description(self) -> str:
        return "C2 or ingress-tool-transfer activity followed by archive creation within 20 minutes"

    _WINDOW = datetime.timedelta(minutes=20)

    _C2_TACTICS = {"Command and Control"}
    _C2_TECHNIQUES = {"T1071", "T1071.001", "T1071.004", "T1105", "T1568.002", "T1572", "T1090"}
    _COLLECTION_TECHNIQUES = {"T1560", "T1560.001"}

    async def evaluate(
        self,
        incidents: Sequence[Incident],
        context: CorrelationContext,
    ) -> ChainResult | None:
        c2 = [
            i for i in incidents
            if (i.mitre_tactic or "") in self._C2_TACTICS
            or (i.mitre_technique or "") in self._C2_TECHNIQUES
        ]
        if not c2:
            return None

        collection = [
            i for i in incidents
            if (i.mitre_technique or "") in self._COLLECTION_TECHNIQUES
        ]
        if not collection:
            return None

        for c2_inc in c2:
            for coll in collection:
                if coll.first_seen < c2_inc.first_seen:
                    continue
                if coll.first_seen - c2_inc.last_seen > self._WINDOW:
                    continue

                return ChainResult(
                    rule_name=self.name,
                    chain_name="C2 / Ingress → Collection (Exfil Staging)",
                    severity="Critical",
                    risk_score=92.0,
                    description=(
                        f"Outbound C2/ingress ({c2_inc.rule_name}) followed by "
                        f"archive creation ({coll.rule_name}) — likely data staging"
                    ),
                    mitre_tactics=["Command and Control", "Collection"],
                    mitre_techniques=sorted({
                        t for t in (c2_inc.mitre_technique, coll.mitre_technique) if t
                    }),
                    contributing_incident_ids=[c2_inc.id, coll.id],
                    contributing_roles=["c2_or_ingress", "collection"],
                    metadata={
                        "c2_rule": c2_inc.rule_name,
                        "collection_rule": coll.rule_name,
                        "elapsed_seconds": int(
                            (coll.first_seen - c2_inc.last_seen).total_seconds()
                        ),
                        "window_minutes": 20,
                    },
                )

        return None
