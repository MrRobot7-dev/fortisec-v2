"""
Detection worker — background task that:
  1. Reads events from the Redis stream (consumer group)
  2. Runs all detection rules against each event
  3. Creates/updates incidents for any detections
  4. Acknowledges the message in Redis

Multiple workers can run in parallel — Redis consumer groups
ensure each event is processed exactly once.

This is the module that DECOUPLES ingestion from detection.
The API returns 202 immediately. This worker does the heavy lifting.
"""

import asyncio
import json
import logging
import time

from app.queue.redis_client import get_redis
from app.db.database import AsyncSessionLocal
from app.detection.engine import run_detection_pipeline
from app.detection.rules.base import DetectionContext
from app.observability import metrics
from app.services.incident_manager import handle_detection_result
from app.config import get_settings

logger = logging.getLogger("fortisec.worker")

async def start_detection_worker(worker_id: int = 0):
    """
    Long-running async task started in main.py's lifespan handler.

    Uses Redis consumer groups so multiple workers can run in parallel.
    Each event is delivered to exactly one worker (no duplicates).
    """
    settings = get_settings()
    redis = await get_redis()
    stream = settings.redis_event_stream
    group = settings.redis_consumer_group
    consumer = f"worker-{worker_id}"

    # Create consumer group if it doesn't exist
    try:
        await redis.xgroup_create(stream, group, id="0", mkstream=True)
        logger.info(f"Created consumer group '{group}' on stream '{stream}'")
    except Exception:
        pass  # Group already exists — this is normal on restart

    logger.info(f"Detection worker '{consumer}' started")

    while True:
        try:
            # Block for up to 5 seconds waiting for new events
            messages = await redis.xreadgroup(
                group, consumer,
                {stream: ">"},  # ">" means only new messages
                count=10,       # Process up to 10 at a time
                block=5000,     # Block 5s if no messages
            )

            # Update liveness gauge each loop iteration — a stalled
            # worker is the silent failure we are guarding against.
            metrics.set_gauge(
                "fortisec_detection_worker_last_tick_ts",
                time.time(),
                labels={"worker_id": str(worker_id)},
            )

            if not messages:
                continue

            for stream_name, entries in messages:
                for msg_id, data in entries:
                    await process_message(
                        msg_id, data, redis, stream, group, settings
                    )
                    metrics.incr("fortisec_events_processed_total")

        except asyncio.CancelledError:
            logger.info(f"Worker '{consumer}' shutting down")
            break
        except Exception as exc:
            logger.error(f"Worker '{consumer}' error: {exc}", exc_info=True)
            await asyncio.sleep(1)  # Brief pause before retry


async def process_message(msg_id, data, redis, stream, group, settings):
    """Process a single event message from the Redis stream."""
    event_id = data.get("event_id", "unknown")
    agent_id = data.get("agent_id", "unknown")

    try:
        payload = json.loads(data.get("payload", "{}"))

        # Run detection pipeline
        async with AsyncSessionLocal() as db:
            context = DetectionContext(
                db_session=db,
                redis_client=redis,
                agent_id=agent_id,
                settings=settings,
            )

            results = await run_detection_pipeline(payload, context)

            # Handle each detection result
            for result in results:
                await handle_detection_result(
                    result=result,
                    event_id=event_id,
                    agent_id=agent_id,
                    db=db,
                )

        # Acknowledge the message — tells Redis we're done with it
        await redis.xack(stream, group, msg_id)

    except Exception as exc:
        logger.error(
            f"Failed to process event {event_id}: {exc}",
            exc_info=True,
        )