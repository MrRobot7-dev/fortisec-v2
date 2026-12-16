"""
Retroactive IOC hunting.

When a new IOC is added (manually or via a feed), this scans the last
HUNT_WINDOW_DAYS of events for any that match it. Matches create
incidents marked retroactive=true so analysts can distinguish
"detected at the time" from "found by hunt later".

This is the most analytically valuable feature in threat intel:
indicators discovered after a campaign starts can find earlier matches
that weren't caught when the events first arrived.
"""

import datetime
import logging
from uuid import uuid4
from sqlalchemy import select, or_

from app.db.database import AsyncSessionLocal
from app.db.models import Event, Incident, IncidentEvent

logger = logging.getLogger("fortisec.ioc_hunting")

HUNT_WINDOW_DAYS = 30
MAX_HITS_PER_HUNT = 500  # safety cap — don't create thousands of incidents

# Field names in event details that might carry each IOC type.
# Keep aligned with detection.rules.ioc_match
HASH_FIELDS = ("sha256", "sha-256", "hash", "file_hash", "md5")
IP_FIELDS = ("source_ip", "destination_ip", "ip_address", "target_ip", "remote_ip", "src_ip", "dst_ip")
DOMAIN_FIELDS = ("domain", "target_domain", "destination_domain", "host", "hostname_target")


def _fields_for(ioc_type: str) -> tuple[str, ...]:
    if ioc_type in ("sha256", "md5"):
        return HASH_FIELDS
    if ioc_type == "ip":
        return IP_FIELDS
    if ioc_type == "domain":
        return DOMAIN_FIELDS
    return ()


async def hunt_ioc(ioc_type: str, value: str, severity: str, source: str) -> dict:
    """
    Scan past events for matches of a single IOC.
    Returns counts: {scanned, matched, incidents_created}.
    """
    fields = _fields_for(ioc_type)
    if not fields:
        return {"scanned": 0, "matched": 0, "incidents_created": 0}

    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=HUNT_WINDOW_DAYS)
    value_lower = value.lower()

    score_map = {"Critical": 90.0, "High": 75.0, "Medium": 55.0, "Low": 35.0}
    score = score_map.get(severity, 75.0)
    mitre_tactic = "Command and Control" if ioc_type in ("ip", "domain") else "Defense Evasion"
    mitre_technique = "T1071" if ioc_type in ("ip", "domain") else "T1027"

    async with AsyncSessionLocal() as db:
        # Build OR conditions across all candidate fields.
        # PostgreSQL JSONB ->> returns text; we lowercase for case-insensitive match.
        # The GIN index on details still helps because we're testing keys.
        conditions = []
        for field in fields:
            # SQL: lower(details->>'<field>') = '<value_lower>'
            from sqlalchemy import func
            conditions.append(func.lower(Event.details[field].astext) == value_lower)

        events = (await db.execute(
            select(Event)
            .where(Event.timestamp >= cutoff, or_(*conditions))
            .order_by(Event.timestamp.desc())
            .limit(MAX_HITS_PER_HUNT)
        )).scalars().all()

        if not events:
            return {"scanned": 0, "matched": 0, "incidents_created": 0}

        # Group matches by agent so each agent gets one retroactive incident
        # (avoids creating 500 incidents for one IOC across one host).
        by_agent: dict = {}
        for ev in events:
            by_agent.setdefault(ev.agent_id, []).append(ev)

        now = datetime.datetime.utcnow()
        incidents_created = 0

        for agent_id, agent_events in by_agent.items():
            first_ev = agent_events[-1]   # oldest
            last_ev = agent_events[0]     # newest

            incident = Incident(
                id=uuid4(),
                agent_id=agent_id,
                rule_name="Threat Intel IOC Match",
                severity=severity,
                risk_score=score,
                first_seen=first_ev.timestamp,
                last_seen=last_ev.timestamp,
                event_count=len(agent_events),
                mitre_tactic=mitre_tactic,
                mitre_technique=mitre_technique,
                incident_metadata={
                    "ioc_type": ioc_type,
                    "ioc_value": value_lower,
                    "ioc_source": source,
                    "retroactive": True,
                    "hunt_window_days": HUNT_WINDOW_DAYS,
                    "matched_event_count": len(agent_events),
                },
                notes=f"[hunt] Retroactive match found by IOC '{value_lower}' (source: {source}). "
                      f"{len(agent_events)} historical event(s) matched.",
            )
            db.add(incident)
            await db.flush()  # need incident.id for the link rows

            for ev in agent_events:
                db.add(IncidentEvent(incident_id=incident.id, event_id=ev.id))

            incidents_created += 1

        await db.commit()

        result = {
            "scanned": HUNT_WINDOW_DAYS,
            "matched": len(events),
            "incidents_created": incidents_created,
        }
        logger.info(
            f"Hunt complete for {ioc_type}={value_lower}: "
            f"{len(events)} matches across {incidents_created} agents"
        )
        return result
