"""
Agent endpoints.

Two auth models here:
  - POST /register is OPEN (no auth) — agents call this to get their API key
  - GET / and GET /{id} require JWT — dashboard users querying agent list
"""

import datetime
import logging
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.auth.api_keys import generate_api_key
from app.auth.dependencies import get_current_user, get_authenticated_agent
from app.auth.rbac import require_role
from app.api.schemas.agents import (
    AgentKeyRotation,
    AgentRegister, AgentRegisterResponse, AgentResponse,
    TimelineEvent, AgentTimeline,
    HeartbeatRequest, HeartbeatResponse,
)
from app.db.database import get_db
from app.db.models import Agent, Event, Incident, IncidentEvent
from app.observability.audit import record_audit

router = APIRouter(prefix="/agents", tags=["Agents"])
logger = logging.getLogger("fortisec.agents")


@router.post("/register", response_model=AgentRegisterResponse, status_code=201)
async def register_agent(
    body: AgentRegister,
    db: AsyncSession = Depends(get_db),
):
    """
    Register an agent. Returns an API key ONCE.

    Phase 6 dedup logic: if ``machine_id_hash`` is provided and matches
    an existing row, we **rotate the API key on the existing agent
    row** instead of creating a new one. This is the post-reimage path
    on lab machines wiped by Deep-Freeze / Faronics — the new boot of
    the agent gets a working credential without flooding the dashboard
    with synthetic "new" agents for the same physical box.
    """
    raw_key, hashed_key = generate_api_key()

    existing: Agent | None = None
    if body.machine_id_hash:
        existing = (await db.execute(
            select(Agent).where(Agent.machine_id_hash == body.machine_id_hash)
        )).scalar_one_or_none()

    if existing is not None:
        # Rebind: rotate the API key, refresh hostname/IP/OS so the
        # dashboard shows current state.
        existing.api_key_hash = hashed_key
        existing.hostname = body.hostname
        existing.ip_address = body.ip_address
        existing.os_version = body.os_version
        if body.agent_version:
            existing.agent_version = body.agent_version
        existing.last_heartbeat = datetime.datetime.utcnow()
        existing.status = "active"

        await record_audit(
            db=db,
            action="agent.rebind_after_reimage",
            resource_type="agent",
            resource_id=str(existing.id),
            details={
                "hostname": body.hostname,
                "ip_address": body.ip_address,
                "trigger": "machine_id_hash_match",
            },
        )
        await db.commit()
        await db.refresh(existing)
        logger.info(
            f"Agent rebind (machine_id match): {existing.hostname} → {existing.id}"
        )
        return AgentRegisterResponse(
            agent_id=existing.id, api_key=raw_key, is_new=False,
        )

    agent = Agent(
        hostname=body.hostname,
        ip_address=body.ip_address,
        os_version=body.os_version,
        agent_version=body.agent_version,
        api_key_hash=hashed_key,
        machine_id_hash=body.machine_id_hash,
    )
    db.add(agent)
    await db.commit()
    await db.refresh(agent)

    return AgentRegisterResponse(
        agent_id=agent.id, api_key=raw_key, is_new=True,
    )


@router.post(
    "/{agent_id}/rotate-key",
    response_model=AgentKeyRotation,
)
async def rotate_agent_key(
    agent_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("admin")),
):
    """Generate a fresh API key for an existing agent, invalidate the
    old one immediately. The new raw key is returned ONCE — admin must
    copy it into the endpoint's ``agent.yaml`` before the agent service
    next restarts (otherwise the agent will fail to authenticate and
    re-register, which would also work but creates an audit-log noise
    spike). Admin-only."""
    agent = (await db.execute(
        select(Agent).where(Agent.id == agent_id)
    )).scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    raw_key, hashed_key = generate_api_key()
    agent.api_key_hash = hashed_key

    await record_audit(
        db=db,
        action="agent.api_key_rotated",
        resource_type="agent",
        resource_id=str(agent.id),
        user_id=user.email,
        details={"hostname": agent.hostname},
    )
    await db.commit()
    await db.refresh(agent)

    return AgentKeyRotation(agent_id=agent.id, api_key=raw_key)


@router.get("/", response_model=list[AgentResponse])
async def list_agents(
    skip: int = 0,
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),  # JWT required
):
    """List all registered agents, newest first."""
    query = select(Agent).order_by(Agent.last_heartbeat.desc())
    result = await db.execute(query.offset(skip).limit(limit))
    return result.scalars().all()


@router.get("/{agent_id}", response_model=AgentResponse)
async def get_agent(
    agent_id: str,
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """Get a single agent by ID."""
    result = await db.execute(select(Agent).where(Agent.id == agent_id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent


@router.post("/heartbeat", response_model=HeartbeatResponse)
async def agent_heartbeat(
    body: HeartbeatRequest,
    agent: Agent = Depends(get_authenticated_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Agent liveness signal. Called every ~60s regardless of event activity.

    Updates last_heartbeat, sets status=active, and stores optional runtime
    stats (buffer depth, dropped events, uptime) in the agent's tags field
    so the dashboard can surface them.
    """
    now = datetime.datetime.utcnow()
    agent.last_heartbeat = now
    agent.status = "active"

    tags = agent.tags or {}
    tags.update({
        "buffer_depth": body.buffer_depth,
        "dropped_events": body.dropped_events,
        "uptime_seconds": body.uptime_seconds,
        "last_heartbeat_stats_at": now.isoformat(),
    })
    agent.tags = tags

    await db.commit()
    return HeartbeatResponse(status="ok", server_time=now)


@router.get("/{agent_id}/timeline", response_model=AgentTimeline)
async def get_agent_timeline(
    agent_id: str,
    page: int = Query(1, ge=1),
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user=Depends(get_current_user),
):
    """
    Full chronological timeline for an agent.

    Returns every event, newest first, with incident linkage:
    if an event triggered a detection, its incident_id/severity/rule
    are included so the frontend can highlight it.
    """
    # Verify agent exists
    agent_result = await db.execute(select(Agent).where(Agent.id == agent_id))
    agent = agent_result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    # Total event count for this agent
    total = (await db.execute(
        select(func.count(Event.id)).where(Event.agent_id == agent_id)
    )).scalar() or 0

    # Fetch events page (newest first)
    events = (await db.execute(
        select(Event)
        .where(Event.agent_id == agent_id)
        .order_by(Event.timestamp.desc())
        .offset((page - 1) * limit)
        .limit(limit)
    )).scalars().all()

    # Batch-load incident linkage for these events
    # Single query: which of these event IDs appear in incident_events?
    event_ids = [e.id for e in events]
    incident_map = {}  # event_id -> (incident_id, severity, rule_name)

    if event_ids:
        links = (await db.execute(
            select(
                IncidentEvent.event_id,
                Incident.id,
                Incident.severity,
                Incident.rule_name,
            )
            .join(Incident, Incident.id == IncidentEvent.incident_id)
            .where(IncidentEvent.event_id.in_(event_ids))
        )).all()
        for row in links:
            incident_map[row[0]] = (row[1], row[2], row[3])

    # Build response
    timeline_events = []
    for e in events:
        link = incident_map.get(e.id)
        timeline_events.append(TimelineEvent(
            id=e.id,
            timestamp=e.timestamp,
            event_type=e.event_type,
            event_id=e.event_id,
            severity_score=e.severity_score,
            details=e.details,
            incident_id=link[0] if link else None,
            incident_severity=link[1] if link else None,
            incident_rule=link[2] if link else None,
        ))

    return AgentTimeline(
        agent=agent,
        events=timeline_events,
        total=total,
        page=page,
        limit=limit,
    )