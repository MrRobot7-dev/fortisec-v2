"""
Incident endpoints — list, detail, status update, assign.

All endpoints require JWT auth.
Status changes require analyst or admin role.
"""

import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.db.database import get_db
from app.db.models import Agent, Incident, IncidentEvent, Event
from app.auth.dependencies import get_current_user
from app.auth.rbac import require_role
from app.detection.mitre import MITRE_TECHNIQUES
from app.observability.audit import record_audit
from app.api.schemas.incidents import (
    IncidentResponse, IncidentDetailResponse, IncidentStatusUpdate, IncidentAssign,
)
from app.api.schemas.events import EventResponse

router = APIRouter(prefix="/incidents", tags=["Incidents"])

ALLOWED_STATUSES = {"Open", "Investigating", "Resolved", "FalsePositive", "Tuning"}


@router.get("/", response_model=list[IncidentResponse])
async def list_incidents(
    severity: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """List incidents with optional severity and status filters."""
    query = select(Incident)

    if severity:
        query = query.where(Incident.severity == severity)
    if status_filter:
        query = query.where(Incident.status == status_filter)

    result = await db.execute(
        query.order_by(Incident.last_seen.desc()).limit(limit)
    )
    return result.scalars().all()


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
async def get_incident_detail(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """
    Full incident detail with linked events and MITRE info.

    This is the drill-down endpoint — called when an analyst
    clicks an incident row in the dashboard.
    """
    result = await db.execute(
        select(Incident).where(Incident.id == incident_id)
    )
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Get linked events via the incident_events join table
    event_ids_q = select(IncidentEvent.event_id).where(
        IncidentEvent.incident_id == incident.id
    )
    events_q = (
        select(Event)
        .where(Event.id.in_(event_ids_q))
        .order_by(Event.timestamp.asc())
    )
    events = (await db.execute(events_q)).scalars().all()

    # MITRE enrichment
    mitre_info = None
    if incident.mitre_technique:
        mitre_info = MITRE_TECHNIQUES.get(incident.mitre_technique)

    return IncidentDetailResponse(
        incident=incident,
        related_events=events,
        mitre_info=mitre_info,
    )


@router.patch(
    "/{incident_id}/status",
    response_model=IncidentResponse,
)
async def update_incident_status(
    incident_id: str,
    body: IncidentStatusUpdate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    """
    Update the status of an incident.

    Allowed transitions: Open → Investigating → Resolved / FalsePositive
    Only analysts and admins can change status.
    """
    if body.status not in ALLOWED_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid status '{body.status}'. Allowed: {sorted(ALLOWED_STATUSES)}",
        )

    result = await db.execute(
        select(Incident).where(Incident.id == incident_id)
    )
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    old_status = incident.status
    incident.status = body.status

    if body.notes:
        # Append notes with author attribution
        existing = incident.notes or ""
        incident.notes = (
            f"{existing}\n[{user.email}] {body.notes}".strip()
        )

    if body.status in ("Resolved", "FalsePositive"):
        incident.resolved_at = datetime.datetime.utcnow()

    # Audit trail
    await record_audit(
        db=db,
        action="incident.status_change",
        resource_type="incident",
        resource_id=str(incident.id),
        user_id=user.email,
        details={"old_status": old_status, "new_status": body.status},
    )

    await db.commit()
    await db.refresh(incident)
    return incident


@router.patch(
    "/{incident_id}/assign",
    response_model=IncidentResponse,
)
async def assign_incident(
    incident_id: str,
    body: IncidentAssign,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    """Assign an incident to an analyst."""
    result = await db.execute(
        select(Incident).where(Incident.id == incident_id)
    )
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.assigned_to = body.assigned_to
    await db.commit()
    await db.refresh(incident)
    return incident