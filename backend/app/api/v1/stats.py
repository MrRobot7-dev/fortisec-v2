"""Dashboard statistics endpoints."""

import datetime
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.db.database import get_db
from app.db.models import Agent, Incident, Event
from app.auth.dependencies import get_current_user
from app.detection.mitre import MITRE_TECHNIQUES

router = APIRouter(prefix="/stats", tags=["Statistics"])


@router.get("/summary")
async def get_summary(
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """
    Aggregate counts for the dashboard KPI strip.

    Returns total agents, total incidents, open incidents,
    incidents broken down by severity, and events in the last hour.
    All queries are COUNT aggregates — no rows materialized.
    """
    total_agents = (
        await db.execute(select(func.count(Agent.id)))
    ).scalar()

    total_incidents = (
        await db.execute(select(func.count(Incident.id)))
    ).scalar()

    open_incidents = (
        await db.execute(
            select(func.count(Incident.id))
            .where(Incident.status == "Open")
        )
    ).scalar()

    # Severity breakdown — single GROUP BY, returns at most 4 rows
    sev_q = (
        select(Incident.severity, func.count(Incident.id))
        .group_by(Incident.severity)
    )
    sev_rows = (await db.execute(sev_q)).all()

    by_severity = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for sev, cnt in sev_rows:
        if sev in by_severity:
            by_severity[sev] = cnt

    # Events in last hour — uses the indexed timestamp column
    one_hour_ago = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
    events_last_hour = (
        await db.execute(
            select(func.count(Event.id))
            .where(Event.timestamp >= one_hour_ago)
        )
    ).scalar()

    return {
        "total_agents": total_agents,
        "total_incidents": total_incidents,
        "open_incidents": open_incidents,
        "incidents_by_severity": by_severity,
        "events_last_hour": events_last_hour,
    }


@router.get("/mitre-heatmap")
async def mitre_heatmap(
    days: int = Query(30, ge=1, le=365),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """
    Aggregated incident counts per MITRE technique over a time window.

    Returns:
      - tactics: list of all unique tactics (columns of the heatmap)
      - techniques: list of {technique_id, technique_name, tactic, count, max_severity}
      - total_incidents: sum across all techniques
      - window_days: the time window applied

    The frontend groups techniques by tactic to render the grid.
    """
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=days)

    # Aggregate incidents by mitre_technique within the window
    rows = (await db.execute(
        select(
            Incident.mitre_technique,
            Incident.severity,
            func.count(Incident.id).label("cnt"),
        )
        .where(
            Incident.last_seen >= cutoff,
            Incident.mitre_technique.is_not(None),
        )
        .group_by(Incident.mitre_technique, Incident.severity)
    )).all()

    SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    SEVERITY_INV = {v: k for k, v in SEVERITY_RANK.items()}

    # Fold severity into per-technique aggregates
    by_technique: dict[str, dict] = {}
    for technique_id, severity, cnt in rows:
        if technique_id not in by_technique:
            by_technique[technique_id] = {"count": 0, "max_severity_rank": 0}
        by_technique[technique_id]["count"] += cnt
        rank = SEVERITY_RANK.get(severity, 0)
        if rank > by_technique[technique_id]["max_severity_rank"]:
            by_technique[technique_id]["max_severity_rank"] = rank

    # Build the technique list — include all known techniques (even with 0 hits)
    # so the heatmap shows coverage gaps too.
    techniques = []
    for tid, meta in MITRE_TECHNIQUES.items():
        agg = by_technique.get(tid, {"count": 0, "max_severity_rank": 0})
        techniques.append({
            "technique_id": tid,
            "technique_name": meta.get("technique"),
            "full_name": meta.get("name"),
            "tactic": meta.get("tactic"),
            "count": agg["count"],
            "max_severity": SEVERITY_INV.get(agg["max_severity_rank"]),
        })

    # Tactic ordering — follow MITRE's canonical kill-chain order
    TACTIC_ORDER = [
        "Initial Access", "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
        "Collection", "Command and Control", "Exfiltration", "Impact",
    ]
    seen_tactics = {t["tactic"] for t in techniques}
    tactics = [t for t in TACTIC_ORDER if t in seen_tactics]
    # Add any unknown tactics at the end (forward-compatibility)
    for t in seen_tactics:
        if t not in tactics:
            tactics.append(t)

    total_incidents = sum(t["count"] for t in techniques)

    return {
        "window_days": days,
        "tactics": tactics,
        "techniques": techniques,
        "total_incidents": total_incidents,
    }

