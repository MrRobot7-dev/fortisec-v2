"""
STIX 2.1 / OpenC2 export endpoints.

Endpoints (all under ``/api/v1/export``):

  GET  /export/incidents/{id}/stix      → single-incident bundle
  POST /export/incidents/stix           → bulk bundle (filter body)
  GET  /export/chains/{id}/stix         → chain campaign bundle
  GET  /export/iocs/stix                → all active IOCs bundle
  GET  /export/commands/{id}/openc2     → command as OpenC2 message
  POST /export/commands/openc2          → translate OpenC2 → FortiSec command

All read endpoints require JWT auth. Writing (the POST /commands/openc2
endpoint that *creates* a command) requires the admin role since it is
functionally identical to the command-channel POST.
"""
from __future__ import annotations

import datetime
import json
import uuid
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.auth.rbac import require_role
from app.db.database import get_db
from app.db.models import (
    AttackChain,
    AttackChainIncident,
    Command,
    IOC,
    Incident,
)
from app.observability.audit import record_audit
from app.services import openc2_translate, stix_export


router = APIRouter(prefix="/export", tags=["Export (STIX/OpenC2)"])


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def _stix_response(bundle) -> Response:
    """Render a stix2 Bundle as the STIX 2.1 media type per spec."""
    return Response(
        content=bundle.serialize(pretty=True),
        media_type="application/stix+json; version=2.1",
    )


# ----------------------------------------------------------------------------
# STIX: Incidents
# ----------------------------------------------------------------------------

@router.get("/incidents/{incident_id}/stix")
async def export_incident_stix(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """One incident → STIX 2.1 Bundle (Identity + Indicator + Attack-Pattern + Relationship)."""
    inc = (await db.execute(
        select(Incident).where(Incident.id == incident_id)
    )).scalar_one_or_none()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    bundle = stix_export.incidents_to_bundle([inc])
    return _stix_response(bundle)


@router.post("/incidents/stix")
async def export_incidents_stix_bulk(
    body: dict[str, Any] = Body(default_factory=dict),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Bulk incident export, filterable.

    Request body fields (all optional)::

        {
            "severity":    "Critical" | "High" | "Medium" | "Low",
            "status":      "Open" | "Investigating" | "Resolved" | "FalsePositive",
            "agent_id":    "<uuid>",
            "since_hours": 24,         // include incidents with last_seen >= now - N hours
            "limit":       500         // hard-capped at 2000 server-side
        }
    """
    query = select(Incident)

    if body.get("severity"):
        query = query.where(Incident.severity == body["severity"])
    if body.get("status"):
        query = query.where(Incident.status == body["status"])
    if body.get("agent_id"):
        query = query.where(Incident.agent_id == body["agent_id"])
    if body.get("since_hours"):
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(hours=int(body["since_hours"]))
        query = query.where(Incident.last_seen >= cutoff)

    limit = min(int(body.get("limit") or 500), 2000)
    incidents = (await db.execute(
        query.order_by(Incident.last_seen.desc()).limit(limit)
    )).scalars().all()

    bundle = stix_export.incidents_to_bundle(incidents)
    return _stix_response(bundle)


# ----------------------------------------------------------------------------
# STIX: Attack Chains
# ----------------------------------------------------------------------------

@router.get("/chains/{chain_id}/stix")
async def export_chain_stix(
    chain_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Chain → STIX 2.1 Campaign bundle with constituent Indicators."""
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Attack chain not found")

    inc_rows = (await db.execute(
        select(Incident)
        .join(AttackChainIncident, AttackChainIncident.incident_id == Incident.id)
        .where(AttackChainIncident.chain_id == chain.id)
        .order_by(Incident.first_seen.asc())
    )).scalars().all()

    bundle = stix_export.chain_to_bundle(chain, inc_rows)
    return _stix_response(bundle)


# ----------------------------------------------------------------------------
# STIX: IOCs
# ----------------------------------------------------------------------------

@router.get("/iocs/stix")
async def export_iocs_stix(
    active_only: bool = True,
    limit: int = 5000,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """All (active by default) IOCs → bundle of Indicator SDOs.

    `limit` is hard-capped at 50,000 server-side."""
    limit = min(max(int(limit), 1), 50_000)

    query = select(IOC)
    if active_only:
        query = query.where(IOC.is_active.is_(True))

    rows = (await db.execute(
        query.order_by(IOC.last_seen.desc()).limit(limit)
    )).scalars().all()

    bundle = stix_export.iocs_to_bundle(rows)
    return _stix_response(bundle)


# ----------------------------------------------------------------------------
# OpenC2: outbound (render an existing command as OpenC2)
# ----------------------------------------------------------------------------

@router.get("/commands/{command_id}/openc2")
async def export_command_openc2(
    command_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
) -> dict[str, Any]:
    """Render an existing FortiSec command as an OpenC2 v1.0 message dict."""
    cmd = (await db.execute(
        select(Command).where(Command.id == command_id)
    )).scalar_one_or_none()
    if not cmd:
        raise HTTPException(status_code=404, detail="Command not found")
    return openc2_translate.command_to_openc2(cmd)


# ----------------------------------------------------------------------------
# OpenC2: inbound (accept an OpenC2 message, create a FortiSec command)
# ----------------------------------------------------------------------------

@router.post("/commands/openc2", status_code=201)
async def issue_command_via_openc2(
    body: dict[str, Any] = Body(...),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("admin")),
) -> dict[str, Any]:
    """Accept an OpenC2 v1.0 message and create the equivalent FortiSec command.

    The actuator's ``endpoint.asset_id`` must contain the FortiSec agent
    UUID. Returns the created command id and the original OpenC2 envelope
    echoed for confirmation.
    """
    try:
        translated = openc2_translate.openc2_to_command_params(body)
    except openc2_translate.OpenC2TranslationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    agent_id = translated.get("agent_id")
    if not agent_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="OpenC2 actuator.endpoint.asset_id (agent_id) is required",
        )

    cmd = Command(
        id=uuid.uuid4(),
        agent_id=agent_id,
        command_type=translated["command_type"],
        parameters=translated["parameters"],
        status="pending",
        created_by=user.email,
        created_at=datetime.datetime.utcnow(),
    )
    db.add(cmd)

    await record_audit(
        db=db,
        action="command.openc2_issued",
        resource_type="command",
        resource_id=str(cmd.id),
        user_id=user.email,
        details={
            "command_type": translated["command_type"],
            "agent_id": str(agent_id),
            "openc2_action": body.get("action"),
        },
    )

    await db.commit()
    return {
        "id": str(cmd.id),
        "status": "queued",
        "command_type": cmd.command_type,
        "openc2_echo": body,
    }
