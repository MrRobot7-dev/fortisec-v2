"""
Event endpoints.

Two auth models:
  - POST /ingest and /ingest/batch use API key auth (agents)
  - GET / uses JWT auth (dashboard users)

The ingestion endpoints now use the services.ingestion pipeline
which persists to PostgreSQL AND enqueues to Redis for async detection.
"""

import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.config import get_settings
from app.db.database import get_db
from app.db.models import Event, Agent
from app.auth.dependencies import get_authenticated_agent, get_current_user
from app.queue.redis_client import get_redis
from app.security.rate_limit import per_agent_ingestion_check
from app.services.ingestion import ingest_event, ingest_event_batch
from app.api.schemas.events import (
    EventIngest, EventBatchIngest, EventResponse, EventList,
    ProcessTreeNode, ProcessTreeResponse,
)

router = APIRouter(prefix="/events", tags=["Events"])


async def _check_agent_rate_limit(agent: Agent, batch_size: int = 1) -> None:
    """Hot-path wrapper: per-agent ingestion quota enforcement.

    Lookup is one Redis INCR per call. Disabled when the configured
    limit is ≤0. Best-effort on Redis errors (allow-through)."""
    settings = get_settings()
    if settings.per_agent_events_per_minute_limit <= 0:
        return
    try:
        redis = await get_redis()
    except Exception:
        return
    await per_agent_ingestion_check(
        redis=redis,
        agent_id=str(agent.id),
        limit_per_minute=settings.per_agent_events_per_minute_limit,
        batch_size=batch_size,
    )


@router.post("/ingest", status_code=202)
async def ingest_single(
    body: EventIngest,
    agent: Agent = Depends(get_authenticated_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Ingest a single event from an agent.
    Persists to DB, enqueues to Redis, returns 202 immediately.
    """
    await _check_agent_rate_limit(agent, batch_size=1)
    event = await ingest_event(
        agent=agent,
        event_type=body.event_type,
        timestamp=body.timestamp,
        details=body.event_details,
        db=db,
    )
    return {"status": "accepted", "event_id": str(event.id)}


@router.post("/ingest/batch", status_code=202)
async def ingest_batch(
    body: EventBatchIngest,
    agent: Agent = Depends(get_authenticated_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Batch event ingestion — agent sends multiple events at once.

    Uses a single DB transaction for all events (not per-event commits)
    to avoid async session state corruption.
    """
    await _check_agent_rate_limit(agent, batch_size=len(body.events))

    events_data = [
        {
            "event_type": ev.event_type,
            "timestamp": ev.timestamp,
            "event_details": ev.event_details,
        }
        for ev in body.events
    ]

    ids = await ingest_event_batch(
        agent=agent,
        events_data=events_data,
        db=db,
    )

    return {"status": "accepted", "count": len(ids), "event_ids": [str(i) for i in ids]}


@router.get("/", response_model=EventList)
async def list_events(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    event_type: str | None = None,
    agent_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Paginated event list for the dashboard."""
    query = select(Event)

    if event_type:
        query = query.where(Event.event_type == event_type)
    if agent_id:
        query = query.where(Event.agent_id == agent_id)

    # Count total
    count_q = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_q)).scalar()

    # Fetch page
    items = (
        await db.execute(
            query.order_by(Event.timestamp.desc())
            .offset((page - 1) * limit)
            .limit(limit)
        )
    ).scalars().all()

    return EventList(items=items, total=total, page=page, limit=limit)


@router.get("/{event_id}/process-tree", response_model=ProcessTreeResponse)
async def get_process_tree(
    event_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """
    Build a process tree for a specific event.

    Uses two data sources:
      1. The event's 'ancestry' array (agent-provided, immediate cache)
      2. DB lookups for sibling/child processes sharing the same parent PID
    """
    result = await db.execute(select(Event).where(Event.id == event_id))
    event = result.scalar_one_or_none()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    # Viewer has platform-wide read-only access, so return any existing event.

    details = event.details or {}

    # Build target node
    target = ProcessTreeNode(
        event_id=event.id,
        pid=details.get("process_id"),
        process_name=details.get("process_name"),
        command_line=details.get("command_line"),
        user=details.get("subject_user_name") or details.get("user"),
        timestamp=event.timestamp,
    )

    # Build ancestor list from agent-provided ancestry
    ancestors = []
    agent_ancestry = details.get("ancestry") or []
    for entry in agent_ancestry:
        if isinstance(entry, dict):
            ancestors.append(ProcessTreeNode(
                pid=entry.get("pid"),
                process_name=entry.get("name"),
            ))

    # Find child processes in DB (same agent, parent_process_id matches this PID)
    my_pid = details.get("process_id")
    if my_pid:
        children_result = await db.execute(
            select(Event)
            .where(
                Event.agent_id == event.agent_id,
                Event.event_id == 4688,
                Event.details["parent_process_id"].astext == my_pid,
            )
            .order_by(Event.timestamp.asc())
            .limit(50)
        )
        for child_evt in children_result.scalars().all():
            cd = child_evt.details or {}
            target.children.append(ProcessTreeNode(
                event_id=child_evt.id,
                pid=cd.get("process_id"),
                process_name=cd.get("process_name"),
                command_line=cd.get("command_line"),
                user=cd.get("subject_user_name") or cd.get("user"),
                timestamp=child_evt.timestamp,
            ))

    return ProcessTreeResponse(target=target, ancestors=ancestors)