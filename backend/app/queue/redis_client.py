# Async Redis connection — singleton, reused across the app.

import redis.asyncio as aioredis
from app.config import get_settings

_redis: aioredis.Redis | None = None


async def get_redis() -> aioredis.Redis:
    """Get or create the shared Redis connection."""
    global _redis
    if _redis is None:
        settings = get_settings()
        _redis = aioredis.from_url(
            settings.redis_url,
            decode_responses=True,
        )
    return _redis


async def close_redis():
    """Close the Redis connection. Called during shutdown."""
    global _redis
    if _redis is not None:
        await _redis.close()
        _redis = None