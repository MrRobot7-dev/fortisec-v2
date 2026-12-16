# Pushes events to Redis Streams for async detection processing.
#
# Why Redis Streams and not a simple list (LPUSH/RPOP):
#   - Consumer groups ensure each event is processed exactly once
#     even with multiple workers
#   - Built-in message acknowledgment (XACK)
#   - Message persistence — events survive Redis restart
#   - XLEN/XINFO for monitoring queue depth

import json
from app.queue.redis_client import get_redis
from app.config import get_settings


async def enqueue_event(event_id: str, agent_id: str, event_data: dict):
    """
    Push an event to the Redis stream for detection processing.

    The API returns 202 immediately after this call.
    Detection happens asynchronously in the worker process.

    Args:
        event_id:   UUID of the persisted event (string)
        agent_id:   UUID of the agent that sent it (string)
        event_data: The event payload (event_type, timestamp, details)
    """
    redis = await get_redis()
    settings = get_settings()

    await redis.xadd(
        settings.redis_event_stream,     # "fortisec:events"
        {
            "event_id": event_id,
            "agent_id": agent_id,
            "payload": json.dumps(event_data),
        },
        maxlen=100_000,  # Cap stream length to prevent unbounded growth
    )