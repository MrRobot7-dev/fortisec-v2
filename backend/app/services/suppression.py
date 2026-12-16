"""Suppression evaluation.

Called from ``incident_manager.handle_detection_result()`` *before* an
incident is created/updated. If any active Suppression matches the
candidate, the incident is silently swallowed and the suppression's
hit_count is bumped.

Active means: ``is_active=True`` AND (``expires_at IS NULL`` OR
``expires_at > now()``).

Match field lookup order (we check each location until we find a
non-empty value):

  hostname        → metadata['hostname']  (incident manager fills this in)
  agent_id        → str(agent_id)
  username        → metadata['username'] | metadata['user']
  process_name    → metadata['process_name']
  command_line    → metadata['command_line']
  parent_process  → metadata['parent_process_name'] | metadata['parent_process']

Operators:

  eq        → case-insensitive equality
  contains  → case-insensitive substring
  regex     → re.search, IGNORECASE; bad patterns are skipped (logged)
"""

from __future__ import annotations

import datetime
import logging
import re
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Suppression
from app.observability import metrics

logger = logging.getLogger("fortisec.suppression")


_FIELD_LOOKUP_PATHS: dict[str, tuple[str, ...]] = {
    "hostname": ("hostname",),
    "agent_id": ("agent_id",),
    "username": ("username", "user"),
    "process_name": ("process_name",),
    "command_line": ("command_line", "cmdline"),
    "parent_process": ("parent_process_name", "parent_process"),
}


def _extract_field(field: str, metadata: dict, agent_id: str) -> str | None:
    if field == "agent_id":
        return str(agent_id) if agent_id else None
    for path in _FIELD_LOOKUP_PATHS.get(field, (field,)):
        val = metadata.get(path)
        if val:
            return str(val)
    return None


def _matches(operator: str, candidate: str, target: str) -> bool:
    if operator == "eq":
        return candidate.lower() == target.lower()
    if operator == "contains":
        return target.lower() in candidate.lower()
    if operator == "regex":
        try:
            return re.search(target, candidate, re.IGNORECASE) is not None
        except re.error as exc:
            logger.warning("Bad regex in suppression: %s (%s)", target, exc)
            return False
    return False


async def _load_active(
    db: AsyncSession, rule_name: str
) -> Iterable[Suppression]:
    now = datetime.datetime.utcnow()
    stmt = select(Suppression).where(
        Suppression.is_active.is_(True),
        (Suppression.rule_name == rule_name) | (Suppression.rule_name.is_(None)),
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [r for r in rows if r.expires_at is None or r.expires_at > now]


async def is_suppressed(
    db: AsyncSession,
    rule_name: str,
    agent_id: str,
    metadata: dict,
) -> Suppression | None:
    """Return the matching Suppression if any, else None.

    Caller is responsible for committing — we mutate ``hit_count`` and
    ``last_hit_at`` on the returned row so the session is dirty by the
    time we return.
    """
    suppressions = await _load_active(db, rule_name)
    for s in suppressions:
        candidate = _extract_field(s.match_field, metadata, agent_id)
        if not candidate:
            continue
        if _matches(s.match_operator, candidate, s.match_value):
            s.hit_count = (s.hit_count or 0) + 1
            s.last_hit_at = datetime.datetime.utcnow()
            metrics.incr(
                "fortisec_incidents_suppressed_total",
                labels={"rule": rule_name},
            )
            logger.info(
                "Suppressed %s incident on agent=%s by suppression %s "
                "(%s %s %r)",
                rule_name, agent_id, s.id,
                s.match_field, s.match_operator, s.match_value,
            )
            return s
    return None
