"""
Agent liveness monitor.

Background task that periodically scans all agents and updates their
status field based on last_heartbeat age. Without this, crashed or
disconnected agents would stay "active" indefinitely.

Status transitions (one-way per sweep):
  last_heartbeat within 2m   → active
  last_heartbeat 2m–5m       → degraded
  last_heartbeat older than 5m → offline
"""

import asyncio
import datetime
import logging

from sqlalchemy import select, update

from app.db.database import AsyncSessionLocal
from app.db.models import Agent

logger = logging.getLogger("fortisec.agent_monitor")

SWEEP_INTERVAL_SECONDS = 30
DEGRADED_AFTER_SECONDS = 120
OFFLINE_AFTER_SECONDS = 300


async def _sweep_once() -> dict[str, int]:
    """Single sweep — returns counts of status transitions."""
    now = datetime.datetime.utcnow()
    degraded_cutoff = now - datetime.timedelta(seconds=DEGRADED_AFTER_SECONDS)
    offline_cutoff = now - datetime.timedelta(seconds=OFFLINE_AFTER_SECONDS)

    counts = {"active": 0, "degraded": 0, "offline": 0}

    async with AsyncSessionLocal() as db:
        # Offline: last_heartbeat older than 5m OR never heartbeated
        offline_result = await db.execute(
            update(Agent)
            .where(
                (Agent.last_heartbeat < offline_cutoff) | (Agent.last_heartbeat.is_(None)),
                Agent.status != "offline",
            )
            .values(status="offline")
        )
        counts["offline"] = offline_result.rowcount or 0

        # Degraded: heartbeat between 2m and 5m ago
        degraded_result = await db.execute(
            update(Agent)
            .where(
                Agent.last_heartbeat < degraded_cutoff,
                Agent.last_heartbeat >= offline_cutoff,
                Agent.status != "degraded",
            )
            .values(status="degraded")
        )
        counts["degraded"] = degraded_result.rowcount or 0

        # Active: heartbeat within 2m (restore if previously degraded/offline)
        active_result = await db.execute(
            update(Agent)
            .where(
                Agent.last_heartbeat >= degraded_cutoff,
                Agent.status != "active",
            )
            .values(status="active")
        )
        counts["active"] = active_result.rowcount or 0

        await db.commit()

    return counts


async def start_agent_monitor():
    """Run the sweep loop forever. Cancelled on shutdown."""
    logger.info(f"Agent monitor started (sweep every {SWEEP_INTERVAL_SECONDS}s)")
    while True:
        try:
            counts = await _sweep_once()
            changed = sum(counts.values())
            if changed > 0:
                logger.info(
                    f"Agent status sweep: "
                    f"{counts['active']} → active, "
                    f"{counts['degraded']} → degraded, "
                    f"{counts['offline']} → offline"
                )
        except asyncio.CancelledError:
            logger.info("Agent monitor stopped")
            raise
        except Exception as exc:
            logger.error(f"Agent monitor sweep failed: {exc}")

        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
