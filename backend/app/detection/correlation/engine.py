"""Correlation pipeline — runs every correlation rule against the
incidents for one agent and returns matched ChainResults.

Per-rule try/except mirrors the single-event engine so a single broken
rule never crashes the worker tick.
"""
from __future__ import annotations

import logging
from typing import Sequence

from app.db.models import Incident
from app.detection.correlation.base import (
    ChainResult,
    CorrelationContext,
    CorrelationRule,
)
from app.detection.correlation.registry import get_correlation_rules


logger = logging.getLogger("fortisec.correlation")


async def run_correlation_pipeline(
    incidents: Sequence[Incident],
    context: CorrelationContext,
) -> list[ChainResult]:
    """Iterate every registered CorrelationRule and collect ChainResults.

    ``incidents`` should already be:
      - Scoped to a single agent (the one in ``context.agent_id``)
      - Within the configured correlation window
      - Sorted by ``first_seen`` ascending
    """
    results: list[ChainResult] = []

    if not incidents:
        return results

    for rule in get_correlation_rules():
        try:
            result = await rule.evaluate(incidents, context)
        except Exception as exc:
            logger.error(
                f"Correlation rule '{rule.name}' crashed: {exc}",
                exc_info=True,
            )
            continue

        if result is None:
            continue

        logger.info(
            f"Chain fired: {result.chain_name} [{result.severity}] "
            f"score={result.risk_score} "
            f"contributing={len(result.contributing_incident_ids)}"
        )
        results.append(result)

    return results
