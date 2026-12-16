"""
AttackChain endpoints — list, detail, status update, assign.

Mirrors the shape of /incidents but operates on the AttackChain
records produced by the Phase 4 correlation engine.

All endpoints require JWT auth. Status changes / assignment require
the analyst or admin role.
"""
from __future__ import annotations

import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas.chains import (
    AttackChainAssign,
    AttackChainDetailResponse,
    AttackChainIncidentLink,
    AttackChainResponse,
    AttackChainStatusUpdate,
)
from app.auth.dependencies import get_current_user
from app.auth.rbac import require_role
from app.db.database import get_db
from app.db.models import (
    AttackChain,
    AttackChainIncident,
    Incident,
)
from app.observability.audit import record_audit


router = APIRouter(prefix="/chains", tags=["Attack Chains"])

ALLOWED_STATUSES = {"Open", "Investigating", "Resolved", "FalsePositive"}


def _serialize_chain(chain: AttackChain, incident_count: int | None = None) -> AttackChainResponse:
    return AttackChainResponse(
        id=chain.id,
        agent_id=chain.agent_id,
        rule_name=chain.rule_name,
        chain_name=chain.chain_name,
        description=chain.description,
        severity=chain.severity,
        risk_score=chain.risk_score,
        status=chain.status,
        assigned_to=chain.assigned_to,
        first_seen=chain.first_seen,
        last_seen=chain.last_seen,
        resolved_at=chain.resolved_at,
        mitre_tactics=chain.mitre_tactics or [],
        mitre_techniques=chain.mitre_techniques or [],
        chain_metadata=chain.chain_metadata or {},
        notes=chain.notes,
        incident_count=incident_count,
    )


@router.get("/", response_model=list[AttackChainResponse])
async def list_chains(
    severity: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    agent_id: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """List attack chains with optional filters."""
    query = select(AttackChain)
    if severity:
        query = query.where(AttackChain.severity == severity)
    if status_filter:
        query = query.where(AttackChain.status == status_filter)
    if agent_id:
        query = query.where(AttackChain.agent_id == agent_id)

    chains = (await db.execute(
        query.order_by(AttackChain.last_seen.desc()).limit(limit)
    )).scalars().all()

    if not chains:
        return []

    # Per-chain incident counts in one query.
    chain_ids = [c.id for c in chains]
    count_rows = (await db.execute(
        select(AttackChainIncident.chain_id, func.count(AttackChainIncident.incident_id))
        .where(AttackChainIncident.chain_id.in_(chain_ids))
        .group_by(AttackChainIncident.chain_id)
    )).all()
    counts = {cid: cnt for cid, cnt in count_rows}

    return [_serialize_chain(c, incident_count=counts.get(c.id, 0)) for c in chains]


@router.get("/{chain_id}", response_model=AttackChainDetailResponse)
async def get_chain_detail(
    chain_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Chain plus its constituent incidents (ordered by first_seen)."""
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Attack chain not found")

    link_rows = (await db.execute(
        select(AttackChainIncident.role, Incident)
        .join(Incident, Incident.id == AttackChainIncident.incident_id)
        .where(AttackChainIncident.chain_id == chain.id)
        .order_by(Incident.first_seen.asc())
    )).all()

    links = [
        AttackChainIncidentLink(role=row[0], incident=row[1]) for row in link_rows
    ]
    return AttackChainDetailResponse(
        chain=_serialize_chain(chain, incident_count=len(links)),
        incidents=links,
    )


@router.patch("/{chain_id}/status", response_model=AttackChainResponse)
async def update_chain_status(
    chain_id: str,
    body: AttackChainStatusUpdate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    if body.status not in ALLOWED_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid status '{body.status}'. Allowed: {sorted(ALLOWED_STATUSES)}",
        )

    chain = (await db.execute(
        select(AttackChain).where(AttackChain.id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Attack chain not found")

    old_status = chain.status
    chain.status = body.status

    if body.notes:
        existing = chain.notes or ""
        chain.notes = f"{existing}\n[{user.email}] {body.notes}".strip()

    if body.status in ("Resolved", "FalsePositive"):
        chain.resolved_at = datetime.datetime.utcnow()

    await record_audit(
        db=db,
        action="attack_chain.status_change",
        resource_type="attack_chain",
        resource_id=str(chain.id),
        user_id=user.email,
        details={"old_status": old_status, "new_status": body.status},
    )

    await db.commit()
    await db.refresh(chain)
    return _serialize_chain(chain)


@router.patch("/{chain_id}/assign", response_model=AttackChainResponse)
async def assign_chain(
    chain_id: str,
    body: AttackChainAssign,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Attack chain not found")

    chain.assigned_to = body.assigned_to
    await db.commit()
    await db.refresh(chain)
    return _serialize_chain(chain)
