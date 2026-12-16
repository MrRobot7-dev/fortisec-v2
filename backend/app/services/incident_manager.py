"""
Incident lifecycle manager.

Handles the core grouping logic:
  - Same rule + same agent + within time window → group into one incident
  - Escalate severity if a new detection is more severe
  - Track max risk score across all contributing events
  - Link every contributing event via the incident_events table
  - Set MITRE fields from the detection result

This replaces the PoC's handle_incident() in engine.py.
Key fix: the PoC had a broken alert suppression system (Alert table
was queried but never written to). This version uses only the
incident grouping window — simpler, correct, and tested.
"""

import datetime
import logging
from uuid import uuid4
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.db.models import Incident, IncidentEvent, Agent
from app.detection.rules.base import DetectionResult
from app.config import get_settings
from app.observability import metrics
from app.services.suppression import is_suppressed
from app.services.digest import send_critical_alert

logger = logging.getLogger("fortisec.incidents")

SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


async def handle_detection_result(
    result: DetectionResult,
    event_id: str,
    agent_id: str,
    db: AsyncSession,
):
    """
    Process a detection result — create or update an incident.

    Grouping logic:
      1. Look for an existing open incident with same rule + agent
         within the grouping window
      2. If found → increment count, escalate severity if needed
      3. If not → create new incident
      4. Always link the triggering event to the incident
    """
    settings = get_settings()
    now = datetime.datetime.utcnow()
    window_start = now - datetime.timedelta(
        minutes=settings.incident_grouping_window_minutes
    )

    # ── Suppression check (Phase 7) ──────────────────────────
    # Enrich metadata with hostname so suppressions can match on it
    # without each rule remembering to fill it in itself.
    suppression_metadata = dict(result.metadata or {})
    if "hostname" not in suppression_metadata:
        hostname_row = await db.execute(
            select(Agent.hostname).where(Agent.id == agent_id)
        )
        hn = hostname_row.scalar_one_or_none()
        if hn:
            suppression_metadata["hostname"] = hn

    suppression = await is_suppressed(
        db,
        rule_name=result.rule_name,
        agent_id=agent_id,
        metadata=suppression_metadata,
    )
    if suppression is not None:
        # is_suppressed already mutated hit_count / last_hit_at; commit so
        # those counters survive even though no incident is created.
        await db.commit()
        return None

    # Look for a groupable incident. During tuning mode, also group onto
    # existing "Tuning" incidents so the baseline week produces clean
    # buckets per (rule, agent).
    groupable_statuses = ["Open", "Investigating"]
    if settings.tuning_mode_enabled:
        groupable_statuses.append("Tuning")
    stmt = (
        select(Incident)
        .where(
            Incident.agent_id == agent_id,
            Incident.rule_name == result.rule_name,
            Incident.status.in_(groupable_statuses),
            Incident.last_seen >= window_start,
        )
        .order_by(Incident.last_seen.desc())
        .limit(1)
    )
    existing = (await db.execute(stmt)).scalar_one_or_none()

    if existing:
        # Update existing incident
        existing.event_count += 1
        existing.last_seen = now

        # Escalate severity if the new detection is worse
        if SEVERITY_ORDER.get(result.severity, 0) > SEVERITY_ORDER.get(existing.severity, 0):
            existing.severity = result.severity

        # Track max risk score
        existing.risk_score = max(existing.risk_score or 0, result.risk_score)

        # Link event to incident
        link = IncidentEvent(incident_id=existing.id, event_id=event_id)
        db.add(link)
        await db.commit()

        metrics.incr(
            "fortisec_incidents_updated_total",
            labels={"severity": existing.severity},
        )

        logger.info(
            f"Updated incident {existing.id}: "
            f"count={existing.event_count} severity={existing.severity}"
        )
        return existing

    # Create new incident
    incident_id = uuid4()
    initial_status = "Tuning" if settings.tuning_mode_enabled else "Open"
    incident = Incident(
        id=incident_id,
        agent_id=agent_id,
        rule_name=result.rule_name,
        severity=result.severity,
        risk_score=result.risk_score,
        status=initial_status,
        mitre_tactic=result.mitre_tactic,
        mitre_technique=result.mitre_technique,
        first_seen=now,
        last_seen=now,
        event_count=1,
        incident_metadata=result.metadata,
    )
    db.add(incident)

    # Link event
    link = IncidentEvent(incident_id=incident_id, event_id=event_id)
    db.add(link)

    await db.commit()

    metrics.incr(
        "fortisec_incidents_created_total",
        labels={"severity": result.severity},
    )
    metrics.incr(
        "fortisec_rule_fires_total",
        labels={"rule": result.rule_name},
    )

    logger.info(
        f"Created incident {incident_id}: "
        f"{result.rule_name} [{result.severity}] score={result.risk_score}"
    )

    # Immediate Critical-alert email (Phase 7). Skipped during tuning
    # mode and when disabled / rate-limited.
    if result.severity == "Critical" and incident.status != "Tuning":
        try:
            await send_critical_alert(incident)
        except Exception as exc:
            logger.warning("Critical-alert dispatch failed: %s", exc)

    return incident