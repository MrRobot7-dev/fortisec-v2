"""
Data lifecycle / retention sweeper.

Runs as a background task in the FastAPI lifespan. Every
``retention_sweep_interval_seconds`` it deletes:

  events                 older than retention_events_days
  audit_logs             older than retention_audit_days
  commands (completed)   older than retention_completed_commands_days

Incidents and AttackChains are NEVER auto-deleted — they are the
analytical product and are the analyst's call to resolve. Linked
``incident_events`` rows are unaffected by event deletion (the event
row goes away but the join row dangles for one tick before the next
sweep cleans orphans). For thesis pilot scale this is a non-issue;
production scale would partition events by month and DETACH old
partitions instead.

At Phase 7 we will also add an ad-hoc DELETE endpoint scoped to admin
for tested-restore-then-purge flows.
"""
from __future__ import annotations

import asyncio
import datetime
import logging

from sqlalchemy import text

from app.config import get_settings
from app.db.database import AsyncSessionLocal


logger = logging.getLogger("fortisec.retention")


async def start_retention_sweeper() -> None:
    """Long-running background task. Cancelled on app shutdown."""
    settings = get_settings()
    interval = max(60, int(settings.retention_sweep_interval_seconds))

    logger.info(
        f"Retention sweeper starting "
        f"(every {interval}s; events={settings.retention_events_days}d, "
        f"audit={settings.retention_audit_days}d, "
        f"commands={settings.retention_completed_commands_days}d)"
    )

    # Sleep once at startup so the rest of the app finishes initialising.
    await asyncio.sleep(interval)

    while True:
        try:
            await _tick(settings)
        except asyncio.CancelledError:
            logger.info("Retention sweeper shutting down")
            raise
        except Exception as exc:
            logger.error(f"Retention tick failed: {exc}", exc_info=True)

        try:
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            raise


async def _tick(settings) -> None:
    now = datetime.datetime.utcnow()
    events_cutoff = now - datetime.timedelta(days=settings.retention_events_days)
    audit_cutoff = now - datetime.timedelta(days=settings.retention_audit_days)
    commands_cutoff = now - datetime.timedelta(
        days=settings.retention_completed_commands_days
    )

    async with AsyncSessionLocal() as db:
        # 1. Delete dangling incident_events first so the FK to events
        #    is clean. Postgres allows the parallel order but doing it
        #    explicitly avoids relying on cascade behaviour.
        res = await db.execute(text("""
            DELETE FROM incident_events
            WHERE event_id IN (
                SELECT id FROM events WHERE timestamp < :cutoff
            )
        """), {"cutoff": events_cutoff})
        deleted_links = res.rowcount or 0

        res = await db.execute(
            text("DELETE FROM events WHERE timestamp < :cutoff"),
            {"cutoff": events_cutoff},
        )
        deleted_events = res.rowcount or 0

        res = await db.execute(
            text("DELETE FROM audit_logs WHERE timestamp < :cutoff"),
            {"cutoff": audit_cutoff},
        )
        deleted_audits = res.rowcount or 0

        res = await db.execute(text("""
            DELETE FROM commands
            WHERE status IN ('executed', 'failed', 'completed')
            AND completed_at < :cutoff
        """), {"cutoff": commands_cutoff})
        deleted_commands = res.rowcount or 0

        await db.commit()

    total = deleted_events + deleted_audits + deleted_commands + deleted_links
    if total > 0:
        logger.info(
            f"Retention sweep: events={deleted_events} "
            f"audit={deleted_audits} commands={deleted_commands} "
            f"orphan_links={deleted_links}"
        )
    else:
        logger.debug("Retention sweep: nothing to delete")
