"""Suppression CRUD endpoints (Phase 7).

Analysts use these during the tuning week to convert observed false
positives into durable allowlist rules. Admin/analyst roles only —
viewers cannot create or modify suppressions.
"""

from __future__ import annotations

from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas.suppressions import SuppressionCreate, SuppressionResponse
from app.auth.rbac import require_role
from app.db.database import get_db
from app.db.models import Suppression
from app.observability.audit import record_audit

router = APIRouter(prefix="/suppressions", tags=["Suppressions"])


@router.get("/", response_model=list[SuppressionResponse])
async def list_suppressions(
    rule_name: str | None = None,
    is_active: bool | None = None,
    limit: int = Query(200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("admin", "analyst", "viewer")),
):
    query = select(Suppression)
    if rule_name:
        query = query.where(Suppression.rule_name == rule_name)
    if is_active is not None:
        query = query.where(Suppression.is_active.is_(is_active))
    rows = (
        await db.execute(query.order_by(Suppression.created_at.desc()).limit(limit))
    ).scalars().all()
    return rows


@router.post("/", response_model=SuppressionResponse, status_code=201)
async def create_suppression(
    body: SuppressionCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("admin", "analyst")),
):
    suppression = Suppression(
        rule_name=body.rule_name,
        match_field=body.match_field,
        match_operator=body.match_operator,
        match_value=body.match_value,
        expires_at=body.expires_at,
        reason=body.reason,
        created_by=user.email,
        is_active=True,
    )
    db.add(suppression)
    await db.commit()
    await db.refresh(suppression)
    await record_audit(
        db,
        user_id=user.email,
        action="suppression.create",
        resource_type="suppression",
        resource_id=str(suppression.id),
        details={
            "rule_name": body.rule_name,
            "match_field": body.match_field,
            "match_operator": body.match_operator,
            "match_value": body.match_value,
        },
    )
    return suppression


@router.delete("/{suppression_id}", status_code=204)
async def delete_suppression(
    suppression_id: UUID,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("admin", "analyst")),
):
    row = await db.get(Suppression, suppression_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    row.is_active = False
    await db.commit()
    await record_audit(
        db,
        user_id=user.email,
        action="suppression.disable",
        resource_type="suppression",
        resource_id=str(suppression_id),
    )
    return None
