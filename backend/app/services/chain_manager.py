"""
Attack-chain lifecycle manager.

Mirrors :mod:`app.services.incident_manager` but for AttackChain rows.

Per-correlation-rule grouping window:
  Same rule + same agent + within ``correlation_dedup_window_minutes``
  → update the existing open chain (extend last_seen, escalate severity,
  link new contributing incidents).
  Else → create a new chain.

Redis dedup key (``fortisec:chain:<agent>:<rule_name>``) prevents the
correlation worker from re-firing the same rule within the window even
if the DB query somehow missed the previous open chain.
"""
from __future__ import annotations

import datetime
import logging
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import AttackChain, AttackChainIncident
from app.detection.correlation.base import ChainResult
from app.detection.rules._lib.redis_keys import correlation_chain_key
from app.observability import metrics
from app.queue.redis_client import get_redis


logger = logging.getLogger("fortisec.chains")

SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


async def handle_chain_result(
    result: ChainResult,
    agent_id,
    db: AsyncSession,
) -> AttackChain | None:
    """Create or update an AttackChain from a ChainResult."""
    settings = get_settings()
    now = datetime.datetime.utcnow()
    window_start = now - datetime.timedelta(
        minutes=settings.correlation_dedup_window_minutes
    )

    # Redis dedup gate — Redis errors should not stop a chain from being
    # written, only from being deduped. So we read the gate but treat
    # failures as "no recent chain".
    redis_recent_fired = False
    try:
        redis = await get_redis()
        dedup_key = correlation_chain_key(str(agent_id), result.rule_name)
        if await redis.exists(dedup_key):
            redis_recent_fired = True
    except Exception:
        pass

    # Look for a groupable existing chain (same rule + agent + recent).
    existing_stmt = (
        select(AttackChain)
        .where(
            AttackChain.agent_id == agent_id,
            AttackChain.rule_name == result.rule_name,
            AttackChain.status.in_(["Open", "Investigating"]),
            AttackChain.last_seen >= window_start,
        )
        .order_by(AttackChain.last_seen.desc())
        .limit(1)
    )
    existing = (await db.execute(existing_stmt)).scalar_one_or_none()

    # If both the Redis flag and the DB say "recent", suppress entirely.
    if existing is None and redis_recent_fired:
        return None

    if existing is not None:
        return await _update_chain(existing, result, db, now)

    return await _create_chain(result, agent_id, db, now, settings)


async def _create_chain(
    result: ChainResult,
    agent_id,
    db: AsyncSession,
    now: datetime.datetime,
    settings,
) -> AttackChain:
    chain_id = uuid4()
    chain = AttackChain(
        id=chain_id,
        agent_id=agent_id,
        rule_name=result.rule_name,
        chain_name=result.chain_name,
        description=result.description,
        severity=result.severity,
        risk_score=result.risk_score,
        status="Open",
        first_seen=now,
        last_seen=now,
        mitre_tactics=result.mitre_tactics or [],
        mitre_techniques=result.mitre_techniques or [],
        chain_metadata=result.metadata or {},
    )
    db.add(chain)
    await db.flush()

    await _link_incidents(chain.id, result, db, now, replace_existing=False)
    await db.commit()

    # Best-effort Redis dedup write.
    try:
        redis = await get_redis()
        dedup_key = correlation_chain_key(str(agent_id), result.rule_name)
        await redis.set(
            dedup_key, "1",
            ex=settings.correlation_dedup_window_minutes * 60,
        )
    except Exception:
        pass

    metrics.incr(
        "fortisec_chains_created_total",
        labels={"rule": result.rule_name, "severity": result.severity},
    )

    logger.info(
        f"Created chain {chain_id}: {result.chain_name} "
        f"[{result.severity}] incidents={len(result.contributing_incident_ids)}"
    )
    return chain


async def _update_chain(
    chain: AttackChain,
    result: ChainResult,
    db: AsyncSession,
    now: datetime.datetime,
) -> AttackChain:
    chain.last_seen = now

    if SEVERITY_ORDER.get(result.severity, 0) > SEVERITY_ORDER.get(chain.severity, 0):
        chain.severity = result.severity

    chain.risk_score = max(chain.risk_score or 0, result.risk_score)

    # Merge MITRE tactic / technique sets without dropping prior context.
    chain.mitre_tactics = sorted(
        set((chain.mitre_tactics or []) + (result.mitre_tactics or []))
    )
    chain.mitre_techniques = sorted(
        set((chain.mitre_techniques or []) + (result.mitre_techniques or []))
    )

    await _link_incidents(chain.id, result, db, now, replace_existing=False)
    await db.commit()

    logger.info(
        f"Updated chain {chain.id}: severity={chain.severity} "
        f"new_incidents={len(result.contributing_incident_ids)}"
    )
    return chain


async def _link_incidents(
    chain_id,
    result: ChainResult,
    db: AsyncSession,
    now: datetime.datetime,
    replace_existing: bool,
) -> None:
    """Link the chain to each contributing incident, idempotently.

    Uses an existence check rather than INSERT ... ON CONFLICT so the
    code is portable to non-PostgreSQL test databases.
    """
    incident_ids = list(result.contributing_incident_ids or [])
    roles = list(result.contributing_roles or [])

    for idx, inc_id in enumerate(incident_ids):
        role = roles[idx] if idx < len(roles) else None

        already_linked = (await db.execute(
            select(AttackChainIncident).where(
                AttackChainIncident.chain_id == chain_id,
                AttackChainIncident.incident_id == inc_id,
            )
        )).scalar_one_or_none()

        if already_linked:
            continue

        db.add(AttackChainIncident(
            chain_id=chain_id,
            incident_id=inc_id,
            role=role,
            created_at=now,
        ))
