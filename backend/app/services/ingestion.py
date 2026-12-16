# The event intake pipeline — the ONLY path for data into the system.
#
# What it does:
#   1. Creates Event records in PostgreSQL
#   2. Updates the agent's last_heartbeat
#   3. Enqueues events to Redis for async detection
#   4. Returns the persisted events
#
# What it replaced:
#   The PoC's endpoints.py had all this logic inline in the route handler,
#   AND ran detection synchronously before returning the HTTP response.
#   Now the route handler calls this service, which persists and enqueues,
#   and returns 202 immediately. Detection runs in a separate worker.

import datetime
import logging
from uuid import uuid4
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Event, Agent
from app.observability import metrics
from app.queue.producer import enqueue_event

logger = logging.getLogger("fortisec.ingestion")


def _make_naive(dt: datetime.datetime) -> datetime.datetime:
    """Strip timezone info for TIMESTAMP WITHOUT TIME ZONE columns.

    The Go agent sends RFC3339 timestamps with UTC offset (e.g. 2026-04-06T08:47:00Z).
    Pydantic parses these as timezone-aware datetimes. PostgreSQL's TIMESTAMP WITHOUT
    TIME ZONE column + asyncpg refuse to mix aware and naive datetimes in the same INSERT.
    Convert to naive UTC so all timestamps are consistent.
    """
    if dt.tzinfo is not None:
        return dt.replace(tzinfo=None)
    return dt


async def ingest_event(
    agent: Agent,
    event_type: str,
    timestamp: datetime.datetime,
    details: dict,
    db: AsyncSession,
) -> Event:
    """
    Process a single incoming event through the ingestion pipeline.

    Used by the single-event ingestion endpoint.
    """
    event_id = uuid4()

    event = Event(
        id=event_id,
        agent_id=agent.id,
        timestamp=_make_naive(timestamp),
        event_type=event_type,
        event_id=details.get("event_id"),
        details=details,
    )
    db.add(event)

    agent.last_heartbeat = datetime.datetime.utcnow()
    agent.status = "active"

    await db.commit()
    await db.refresh(event)

    metrics.incr("fortisec_events_ingested_total")

    # Enqueue for async detection (non-blocking).
    # If Redis is down, the event is STILL persisted in PostgreSQL.
    try:
        await enqueue_event(
            event_id=str(event_id),
            agent_id=str(agent.id),
            event_data={
                "event_type": event_type,
                "timestamp": timestamp.isoformat(),
                "details": details,
            },
        )
    except Exception as exc:
        logger.error(f"Failed to enqueue event {event_id}: {exc}")
        metrics.incr("fortisec_events_enqueue_failures_total")

    return event


async def ingest_event_batch(
    agent: Agent,
    events_data: list[dict],
    db: AsyncSession,
) -> list[Event]:
    """
    Process multiple events in a SINGLE transaction.

    This avoids the session corruption caused by calling commit()
    multiple times in a loop on the same async session. All events
    are inserted together, agent heartbeat is updated once, and
    a single commit is issued.

    Args:
        events_data: list of dicts with keys: event_type, timestamp, event_details
    """
    persisted = []

    for ev in events_data:
        eid = uuid4()
        event = Event(
            id=eid,
            agent_id=agent.id,
            timestamp=_make_naive(ev["timestamp"]),
            event_type=ev["event_type"],
            event_id=ev["event_details"].get("event_id"),
            details=ev["event_details"],
        )
        db.add(event)
        persisted.append((eid, ev))

    # Update heartbeat once — not per event
    agent.last_heartbeat = datetime.datetime.utcnow()
    agent.status = "active"

    await db.commit()

    metrics.incr("fortisec_events_ingested_total", by=len(persisted))

    # Enqueue all events to Redis for async detection
    for eid, ev in persisted:
        try:
            await enqueue_event(
                event_id=str(eid),
                agent_id=str(agent.id),
                event_data={
                    "event_type": ev["event_type"],
                    "timestamp": ev["timestamp"].isoformat(),
                    "details": ev["event_details"],
                },
            )
        except Exception as exc:
            logger.error(f"Failed to enqueue event {eid}: {exc}")
            metrics.incr("fortisec_events_enqueue_failures_total")

    return [eid for eid, _ in persisted]