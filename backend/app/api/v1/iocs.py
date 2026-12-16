"""
IOC management endpoints.

Analysts add/remove threat intelligence indicators here.
The detection engine uses these via app.services.ioc_service.
"""

import asyncio
import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.db.database import get_db
from app.db.models import IOC
from app.auth.dependencies import get_current_user
from app.auth.rbac import require_role
from app.services.ioc_service import add_to_cache, remove_from_cache
from app.services.ioc_feeds import refresh_feeds_once
from app.services.ioc_hunting import hunt_ioc
from app.observability.audit import record_audit
from app.api.schemas.iocs import IOCCreate, IOCResponse

router = APIRouter(prefix="/iocs", tags=["IOCs"])


@router.get("/", response_model=list[IOCResponse])
async def list_iocs(
    ioc_type: str | None = None,
    is_active: bool | None = None,
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """List IOCs with optional filters by type and active status."""
    query = select(IOC)
    if ioc_type:
        query = query.where(IOC.ioc_type == ioc_type.lower())
    if is_active is not None:
        query = query.where(IOC.is_active.is_(is_active))

    result = await db.execute(
        query.order_by(IOC.last_seen.desc()).limit(limit)
    )
    return result.scalars().all()


@router.post("/", response_model=IOCResponse, status_code=201)
async def create_ioc(
    body: IOCCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    """Add a new IOC. Returns 409 if (ioc_type, value) already exists."""
    # Check existing
    existing = await db.execute(
        select(IOC).where(IOC.ioc_type == body.ioc_type, IOC.value == body.value)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"IOC already exists ({body.ioc_type}={body.value})",
        )

    now = datetime.datetime.utcnow()
    ioc = IOC(
        ioc_type=body.ioc_type,
        value=body.value,
        severity=body.severity,
        source=body.source,
        description=body.description,
        expires_at=body.expires_at,
        first_seen=now,
        last_seen=now,
        is_active=True,
    )
    db.add(ioc)
    await db.commit()
    await db.refresh(ioc)

    # Update Redis cache so detection picks it up immediately
    await add_to_cache(body.ioc_type, body.value)

    await record_audit(
        db=db,
        action="ioc.create",
        resource_type="ioc",
        resource_id=str(ioc.id),
        user_id=user.email,
        details={"type": body.ioc_type, "value": body.value, "source": body.source},
    )

    # Kick off retroactive hunt as a background task (non-blocking).
    # The analyst sees the IOC created immediately; the hunt scans
    # past events in the background and creates incidents for matches.
    asyncio.create_task(
        hunt_ioc(body.ioc_type, body.value, body.severity, body.source)
    )

    return ioc


@router.delete("/{ioc_id}", status_code=204)
async def delete_ioc(
    ioc_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    """Permanently delete an IOC. Use deactivate instead if you might restore it."""
    result = await db.execute(select(IOC).where(IOC.id == ioc_id))
    ioc = result.scalar_one_or_none()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")

    ioc_type, value = ioc.ioc_type, ioc.value
    await db.delete(ioc)
    await db.commit()

    await remove_from_cache(ioc_type, value)

    await record_audit(
        db=db,
        action="ioc.delete",
        resource_type="ioc",
        resource_id=ioc_id,
        user_id=user.email,
        details={"type": ioc_type, "value": value},
    )


@router.post("/refresh-feeds")
async def refresh_feeds(
    user=Depends(require_role("analyst", "admin")),
):
    """
    Manually trigger an OSS feed refresh (URLhaus + ThreatFox).

    Returns counts. Normally runs every 6 hours automatically;
    this endpoint lets analysts force a pull (useful for demos or
    after a known compromise when you want immediate intel).
    """
    summary = await refresh_feeds_once()
    return {"status": "ok", "summary": summary}


@router.get("/stats")
async def ioc_stats(
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Aggregate stats for the IOC management page header."""
    rows = (await db.execute(
        select(IOC.ioc_type, func.count(IOC.id))
        .where(IOC.is_active.is_(True))
        .group_by(IOC.ioc_type)
    )).all()

    by_type = {t: 0 for t in ("sha256", "md5", "ip", "domain")}
    for ioc_type, cnt in rows:
        by_type[ioc_type] = cnt

    total_hits = (await db.execute(
        select(func.coalesce(func.sum(IOC.hit_count), 0))
    )).scalar() or 0

    return {
        "by_type": by_type,
        "total_active": sum(by_type.values()),
        "total_hits": total_hits,
    }
