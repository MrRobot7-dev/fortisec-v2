# Core detection pipeline — runs all rules against an event.
# Called by the worker for each event consumed from Redis.

import logging
from app.detection.registry import get_rules
from app.detection.rules.base import DetectionResult, DetectionContext

logger = logging.getLogger("fortisec.detection")


async def run_detection_pipeline(
    event: dict,
    context: DetectionContext,
) -> list[DetectionResult]:
    """
    Run all registered rules against a single event.
    Returns a list of DetectionResults (0 or more rules may fire).

    Key design decisions:
      - Pre-filter by event_type so rules that can't match are skipped
      - Each rule is wrapped in try/except so one crash doesn't stop others
      - Results are collected and returned, not acted on — the caller
        (worker.py) decides what to do with them
    """
    results: list[DetectionResult] = []
    event_type = event.get("event_type", "")

    for rule in get_rules():
        # Pre-filter: skip rules that don't care about this event type
        if rule.event_types and event_type not in rule.event_types:
            continue

        try:
            result = await rule.evaluate(event, context)
            if result:
                logger.info(
                    f"Detection fired: {result.rule_name} "
                    f"[{result.severity}] score={result.risk_score} "
                    f"mitre={result.mitre_technique}"
                )
                results.append(result)
        except Exception as exc:
            # One rule crashing must NEVER stop the others
            logger.error(f"Rule '{rule.name}' failed: {exc}", exc_info=True)

    return results