"""
IOC expiry sweeper.

Hourly background task that:
  1. Marks expired IOCs (expires_at < now) as is_active=False
  2. Removes them from the Redis cache so detection stops using them

Why this matters: IPs and domains get reassigned, malware families
fade out. Stale indicators produce false positives. Auto-expiry keeps
the active set fresh without analyst intervention.

Manual IOCs (created via the dashboard) typically have no expires_at
and stay active indefinitely. Feed-sourced IOCs have a 30-day default
that gets refreshed on each feed pull (so currently-distributed malware
stays in the active set).
"""

import asyncio
import datetime
import logging

from sqlalchemy import select, update

from app.db.database import AsyncSessionLocal
from app.db.models import IOC
from app.services.ioc_service import remove_from_cache

logger = logging.getLogger("fortisec.ioc_expiry")

SWEEP_INTERVAL_SECONDS = 3600  # 1 hour


async def _sweep_once() -> dict:
    """Single sweep — returns counts."""
    now = datetime.datetime.utcnow()
    deactivated = 0
    removed_from_cache = 0

    async with AsyncSessionLocal() as db:
        # Find IOCs that need to be deactivated
        expired = (await db.execute(
            select(IOC.id, IOC.ioc_type, IOC.value)
            .where(
                IOC.is_active.is_(True),
                IOC.expires_at.is_not(None),
                IOC.expires_at < now,
            )
        )).all()

        if not expired:
            return {"deactivated": 0, "cache_removed": 0}

        # Bulk mark inactive
        ids = [row[0] for row in expired]
        result = await db.execute(
            update(IOC)
            .where(IOC.id.in_(ids))
            .values(is_active=False)
        )
        await db.commit()
        deactivated = result.rowcount or 0

        # Remove from Redis cache (one-by-one is fine; expiry isn't hot-path)
        for _, ioc_type, value in expired:
            try:
                await remove_from_cache(ioc_type, value)
                removed_from_cache += 1
            except Exception as exc:
                logger.warning(f"Failed to remove {ioc_type}={value} from cache: {exc}")

    return {"deactivated": deactivated, "cache_removed": removed_from_cache}


async def start_ioc_expiry_sweeper():
    """Run the sweep loop forever. Cancelled on shutdown."""
    logger.info(f"IOC expiry sweeper started (every {SWEEP_INTERVAL_SECONDS}s)")
    while True:
        try:
            counts = await _sweep_once()
            if counts["deactivated"] > 0:
                logger.info(
                    f"IOC expiry sweep: {counts['deactivated']} deactivated, "
                    f"{counts['cache_removed']} removed from cache"
                )
        except asyncio.CancelledError:
            logger.info("IOC expiry sweeper stopped")
            raise
        except Exception as exc:
            logger.error(f"IOC expiry sweep failed: {exc}")

        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
