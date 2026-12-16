"""Correlation worker — periodically scans recent incidents for
multi-incident attack chains.

Lifecycle (started in main.py's lifespan handler):

    while running:
        sleep settings.correlation_worker_interval_seconds
        cutoff = now - settings.correlation_window_minutes
        for agent in distinct(Incident.agent_id where last_seen >= cutoff):
            incidents = SELECT * FROM incidents WHERE agent_id=agent AND last_seen >= cutoff
            chains   = run_correlation_pipeline(incidents, ctx)
            for chain in chains:
                chain_manager.handle_chain_result(chain, agent_id, db)

Design notes:

- A single async task per backend instance is sufficient for thesis
  scale (≤50 agents). If we ever scale out, a Redis lock keyed by
  ``fortisec:correlation:lock`` would let multiple instances run
  safely. Out of scope for v2.
- Best-effort: any exception inside one tick is logged and we sleep
  before the next tick. The worker never dies on a single bad agent.
"""
from __future__ import annotations

import asyncio
import datetime
import logging

from sqlalchemy import select, distinct

from app.config import get_settings
from app.db.database import AsyncSessionLocal
from app.db.models import Incident
from app.detection.correlation.base import CorrelationContext
from app.detection.correlation.engine import run_correlation_pipeline
from app.queue.redis_client import get_redis
from app.services.chain_manager import handle_chain_result


logger = logging.getLogger("fortisec.correlation.worker")


async def start_correlation_worker() -> None:
    """Long-running background task. Cancelled on app shutdown."""
    settings = get_settings()
    interval = max(5, int(settings.correlation_worker_interval_seconds))

    logger.info(
        f"Correlation worker starting "
        f"(interval={interval}s, window={settings.correlation_window_minutes}m)"
    )

    # Sleep once at startup so detection workers can come up first.
    await asyncio.sleep(interval)

    while True:
        try:
            await _tick(settings)
        except asyncio.CancelledError:
            logger.info("Correlation worker shutting down")
            raise
        except Exception as exc:
            logger.error(f"Correlation tick failed: {exc}", exc_info=True)

        try:
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            raise


async def _tick(settings) -> None:
    """One pass over all agents with recent incidents."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(
        minutes=settings.correlation_window_minutes
    )

    redis = await get_redis()

    async with AsyncSessionLocal() as db:
        agent_rows = (await db.execute(
            select(distinct(Incident.agent_id)).where(Incident.last_seen >= cutoff)
        )).all()

        agent_ids = [row[0] for row in agent_rows]
        if not agent_ids:
            return

        logger.debug(f"Correlation tick: {len(agent_ids)} active agents in window")

        for agent_uuid in agent_ids:
            try:
                incidents = (await db.execute(
                    select(Incident)
                    .where(
                        Incident.agent_id == agent_uuid,
                        Incident.last_seen >= cutoff,
                    )
                    .order_by(Incident.first_seen.asc())
                )).scalars().all()

                if len(incidents) < 2:
                    # No chain possible from a single incident.
                    continue

                context = CorrelationContext(
                    db_session=db,
                    redis_client=redis,
                    agent_id=str(agent_uuid),
                    settings=settings,
                )

                chains = await run_correlation_pipeline(incidents, context)

                for chain in chains:
                    await handle_chain_result(
                        result=chain,
                        agent_id=agent_uuid,
                        db=db,
                    )
            except Exception as exc:
                logger.error(
                    f"Correlation failed for agent {agent_uuid}: {exc}",
                    exc_info=True,
                )
