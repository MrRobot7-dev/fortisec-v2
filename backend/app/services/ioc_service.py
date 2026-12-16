"""
IOC service — threat intelligence cache + matching.

Loads active IOCs from PostgreSQL into Redis sets at startup.
Detection rules call match() in the hot path — Redis SISMEMBER is O(1)
and avoids hitting the DB on every event.

Cache keys:
  fortisec:iocs:sha256   → set of known-bad SHA-256 hashes
  fortisec:iocs:md5      → set of known-bad MD5 hashes
  fortisec:iocs:ip       → set of known-bad IPs
  fortisec:iocs:domain   → set of known-bad domains

Hits are tracked by incrementing IOC.hit_count in DB (best-effort,
fire-and-forget so detection latency stays low).
"""

import datetime
import logging
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import AsyncSessionLocal
from app.db.models import IOC
from app.queue.redis_client import get_redis

logger = logging.getLogger("fortisec.ioc")

CACHE_PREFIX = "fortisec:iocs:"
SUPPORTED_TYPES = {"sha256", "md5", "ip", "domain"}


def _key(ioc_type: str) -> str:
    return f"{CACHE_PREFIX}{ioc_type}"


async def load_cache() -> dict[str, int]:
    """
    Hydrate Redis sets from DB. Called at startup and after bulk imports.
    Returns counts per type.
    """
    redis = await get_redis()
    counts = {t: 0 for t in SUPPORTED_TYPES}
    now = datetime.datetime.utcnow()

    # Clear existing cache first (safe — load is the source of truth)
    for t in SUPPORTED_TYPES:
        await redis.delete(_key(t))

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(IOC.ioc_type, IOC.value).where(
                IOC.is_active.is_(True),
                # Skip expired
                (IOC.expires_at.is_(None)) | (IOC.expires_at > now),
            )
        )
        for ioc_type, value in result.all():
            if ioc_type not in SUPPORTED_TYPES:
                continue
            await redis.sadd(_key(ioc_type), value.lower())
            counts[ioc_type] += 1

    logger.info(
        f"IOC cache hydrated: "
        f"sha256={counts['sha256']}, md5={counts['md5']}, "
        f"ip={counts['ip']}, domain={counts['domain']}"
    )
    return counts


async def add_to_cache(ioc_type: str, value: str) -> None:
    """Add a single IOC to the Redis cache."""
    if ioc_type not in SUPPORTED_TYPES:
        return
    redis = await get_redis()
    await redis.sadd(_key(ioc_type), value.lower())


async def remove_from_cache(ioc_type: str, value: str) -> None:
    """Remove a single IOC from the Redis cache."""
    if ioc_type not in SUPPORTED_TYPES:
        return
    redis = await get_redis()
    await redis.srem(_key(ioc_type), value.lower())


async def match(ioc_type: str, value: str) -> bool:
    """
    Check if a value matches a known IOC.
    Hot path — used by detection rules. Single Redis SISMEMBER call.
    """
    if not value or ioc_type not in SUPPORTED_TYPES:
        return False
    redis = await get_redis()
    return bool(await redis.sismember(_key(ioc_type), value.lower()))


async def record_hit(ioc_type: str, value: str, db: AsyncSession) -> None:
    """
    Increment hit_count and update last_seen on a matching IOC.
    Best-effort — failures are logged but don't propagate to detection.
    """
    try:
        await db.execute(
            update(IOC)
            .where(IOC.ioc_type == ioc_type, IOC.value == value.lower())
            .values(
                hit_count=IOC.hit_count + 1,
                last_seen=datetime.datetime.utcnow(),
            )
        )
        await db.commit()
    except Exception as exc:
        logger.warning(f"Failed to record IOC hit ({ioc_type}={value}): {exc}")
