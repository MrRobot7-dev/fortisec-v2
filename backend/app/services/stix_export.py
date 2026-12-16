"""
STIX 2.1 export — converts FortiSec records to OASIS STIX 2.1 bundles.

Three converters mirror the three primary FortiSec analytical objects:

  Incident      → STIX Indicator (+ Observed-Data per linked event)
  AttackChain   → STIX Campaign  (+ Indicators per constituent incident)
  IOC           → STIX Indicator (one per row)

Every bundle is anchored by a single FortiSec ``identity`` SDO so the
receiving SIEM can deduplicate by producer. MITRE technique IDs are
expressed as ``attack-pattern`` SDOs whenever an incident references
one, linked back to the indicator with a ``relationship`` SDO of type
``indicates``.

Library: ``stix2`` (MITRE-maintained reference implementation).
"""
from __future__ import annotations

import datetime
from typing import Iterable

import stix2

from app.db.models import AttackChain, IOC, Incident


# Stable identity for all FortiSec-produced SDOs. The UUID is hard-coded
# so that bundles produced by different backend instances over the
# project lifetime carry a consistent producer reference, allowing
# downstream SIEMs to deduplicate by `created_by_ref`.
FORTISEC_IDENTITY_ID = "identity--c4f0e6a1-3b8f-4c1e-9c7a-f2dd0e3b1d2c"

FORTISEC_IDENTITY = stix2.Identity(
    id=FORTISEC_IDENTITY_ID,
    name="FortiSec EDR",
    identity_class="system",
    description=(
        "FortiSec v2 self-hosted Endpoint Detection and Response platform. "
        "Producer of indicators, observed-data and campaigns in this bundle."
    ),
)


# ---------------------------------------------------------------------------
# IOC → Indicator
# ---------------------------------------------------------------------------

# Map FortiSec IOC type → STIX 2.1 pattern fragment template.
# The patterns are case-sensitive per spec, so we lower-case the value
# on output for hash/IP/domain (case-insensitive matching).
_IOC_PATTERN_TEMPLATES: dict[str, str] = {
    "sha256":  "[file:hashes.'SHA-256' = '{value}']",
    "md5":     "[file:hashes.MD5 = '{value}']",
    "ip":      "[ipv4-addr:value = '{value}']",
    "domain":  "[domain-name:value = '{value}']",
}

_SEVERITY_TO_CONFIDENCE: dict[str, int] = {
    "Low": 35,
    "Medium": 55,
    "High": 75,
    "Critical": 90,
}


def ioc_to_indicator(row: IOC) -> stix2.Indicator | None:
    """Convert one IOC row to a STIX 2.1 Indicator SDO.

    Returns None if the IOC type is unsupported (so the caller can skip
    quietly rather than crash on an unknown type added later)."""
    template = _IOC_PATTERN_TEMPLATES.get(row.ioc_type)
    if template is None:
        return None

    pattern = template.format(value=str(row.value).lower())
    return stix2.Indicator(
        id=f"indicator--{row.id}",
        created_by_ref=FORTISEC_IDENTITY_ID,
        created=_to_dt(row.first_seen),
        modified=_to_dt(row.last_seen),
        valid_from=_to_dt(row.first_seen),
        valid_until=_to_dt(row.expires_at) if row.expires_at else None,
        name=f"IOC: {row.ioc_type}={str(row.value)[:48]}",
        description=row.description or f"{row.ioc_type} indicator from source {row.source}",
        indicator_types=["malicious-activity"],
        pattern_type="stix",
        pattern=pattern,
        confidence=_SEVERITY_TO_CONFIDENCE.get(row.severity, 50),
        labels=[row.source] if row.source else None,
    )


def iocs_to_bundle(rows: Iterable[IOC]) -> stix2.Bundle:
    """Bundle a queryset of IOCs together with the FortiSec identity."""
    indicators = [ind for row in rows if (ind := ioc_to_indicator(row)) is not None]
    return stix2.Bundle(
        objects=[FORTISEC_IDENTITY, *indicators],
        allow_custom=False,
    )


# ---------------------------------------------------------------------------
# Incident → Indicator (+ Attack-Pattern, + Relationship)
# ---------------------------------------------------------------------------

def incident_to_objects(inc: Incident) -> list[stix2.v21._STIXBase21]:
    """Return [Indicator, (optional) Attack-Pattern, (optional) Relationship]
    representing one incident."""
    # The indicator's pattern is intentionally synthetic — we are
    # describing the rule that fired, not a primitive observable. Real
    # observable fields (process name, command line, IPs) live in the
    # description / external references so analysts can still grep them.
    metadata = inc.incident_metadata or {}
    parts: list[str] = []
    for k in ("process_name", "command_line", "user", "source_ip", "domain"):
        v = metadata.get(k)
        if isinstance(v, str) and v:
            parts.append(f"{k}={v[:120]}")
    description = (
        f"FortiSec incident — rule={inc.rule_name}, severity={inc.severity}, "
        f"event_count={inc.event_count}. "
        + " | ".join(parts)
    )

    indicator_pattern = (
        f"[x-fortisec-incident:rule = '{_escape(inc.rule_name)}']"
    )

    indicator = stix2.Indicator(
        id=f"indicator--{inc.id}",
        created_by_ref=FORTISEC_IDENTITY_ID,
        created=_to_dt(inc.first_seen),
        modified=_to_dt(inc.last_seen),
        valid_from=_to_dt(inc.first_seen),
        name=f"{inc.rule_name} on agent {str(inc.agent_id)[:8]}",
        description=description,
        indicator_types=["malicious-activity"],
        pattern_type="stix",
        pattern=indicator_pattern,
        confidence=_SEVERITY_TO_CONFIDENCE.get(inc.severity, 50),
        labels=[inc.severity, inc.status],
        allow_custom=True,
    )

    objects: list[stix2.v21._STIXBase21] = [indicator]

    if inc.mitre_technique:
        ap = _attack_pattern(inc.mitre_technique, inc.mitre_tactic)
        objects.append(ap)
        objects.append(stix2.Relationship(
            id=_relationship_id(indicator.id, ap.id, "indicates"),
            created_by_ref=FORTISEC_IDENTITY_ID,
            relationship_type="indicates",
            source_ref=indicator.id,
            target_ref=ap.id,
        ))

    return objects


def incidents_to_bundle(incidents: Iterable[Incident]) -> stix2.Bundle:
    objects: list[stix2.v21._STIXBase21] = [FORTISEC_IDENTITY]
    for inc in incidents:
        objects.extend(incident_to_objects(inc))
    return stix2.Bundle(objects=objects, allow_custom=True)


# ---------------------------------------------------------------------------
# AttackChain → Campaign (+ Indicators per constituent incident)
# ---------------------------------------------------------------------------

def chain_to_bundle(
    chain: AttackChain,
    constituent_incidents: Iterable[Incident],
) -> stix2.Bundle:
    """Render an attack chain as STIX Campaign + constituent Indicators.

    The chain itself maps to a Campaign SDO. Each constituent incident
    maps to its own Indicator (with attack-pattern and relationship as
    in :func:`incident_to_objects`). A second set of relationships
    links the campaign to each constituent indicator with
    ``relationship_type="uses"``.
    """
    campaign = stix2.Campaign(
        id=f"campaign--{chain.id}",
        created_by_ref=FORTISEC_IDENTITY_ID,
        created=_to_dt(chain.first_seen),
        modified=_to_dt(chain.last_seen),
        name=chain.chain_name,
        description=(
            chain.description
            or f"FortiSec attack chain ({chain.rule_name}); severity={chain.severity}"
        ),
        first_seen=_to_dt(chain.first_seen),
        last_seen=_to_dt(chain.last_seen),
        labels=[chain.severity, chain.status],
        allow_custom=True,
    )

    objects: list[stix2.v21._STIXBase21] = [FORTISEC_IDENTITY, campaign]

    # Attack-pattern SDOs for every distinct technique covered by the chain
    seen_ap: set[str] = set()
    for tech in chain.mitre_techniques or []:
        ap = _attack_pattern(tech, None)
        if ap.id in seen_ap:
            continue
        seen_ap.add(ap.id)
        objects.append(ap)
        objects.append(stix2.Relationship(
            id=_relationship_id(campaign.id, ap.id, "uses"),
            created_by_ref=FORTISEC_IDENTITY_ID,
            relationship_type="uses",
            source_ref=campaign.id,
            target_ref=ap.id,
        ))

    # Constituent indicators
    for inc in constituent_incidents:
        for obj in incident_to_objects(inc):
            objects.append(obj)
            if obj.type == "indicator":
                objects.append(stix2.Relationship(
                    id=_relationship_id(campaign.id, obj.id, "uses"),
                    created_by_ref=FORTISEC_IDENTITY_ID,
                    relationship_type="uses",
                    source_ref=campaign.id,
                    target_ref=obj.id,
                ))

    return stix2.Bundle(objects=objects, allow_custom=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Deterministic UUID5 namespace for MITRE attack-pattern SDO IDs, so two
# bundles describing the same technique reuse the same SDO id.
_ATTACK_PATTERN_NAMESPACE_HEX = "8c97c87d35f04a4cb4d6c1f3aa2d7d6e"
# Separate namespace for relationship SDOs so they cannot collide with
# attack-pattern IDs even if hash inputs happened to match.
_RELATIONSHIP_NAMESPACE_HEX = "d4b6c8e6c4e44f53b5d7b8c2e6c8e6d4"


def _attack_pattern(technique_id: str, tactic: str | None) -> stix2.AttackPattern:
    """Build (or rebuild) an attack-pattern SDO for a MITRE technique.

    The SDO id is derived deterministically from the technique id so
    repeated exports of the same incident reuse the same ID across
    bundles."""
    import uuid as _uuid
    namespace = _uuid.UUID(_ATTACK_PATTERN_NAMESPACE_HEX)
    ap_uuid = _uuid.uuid5(namespace, technique_id)

    return stix2.AttackPattern(
        id=f"attack-pattern--{ap_uuid}",
        created_by_ref=FORTISEC_IDENTITY_ID,
        name=f"MITRE {technique_id}" + (f" ({tactic})" if tactic else ""),
        external_references=[{
            "source_name": "mitre-attack",
            "external_id": technique_id,
            "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
        }],
    )


def _relationship_id(source_ref: str, target_ref: str, rel_type: str) -> str:
    """Build a STIX-2.1-spec-compliant relationship id.

    STIX requires ``<type>--<UUID>`` — any extra structure breaks
    validation. We derive a deterministic UUID5 from the triple so two
    exports of the same logical edge produce the same id.
    """
    import uuid as _uuid
    namespace = _uuid.UUID(_RELATIONSHIP_NAMESPACE_HEX)
    rel_uuid = _uuid.uuid5(namespace, f"{source_ref}|{target_ref}|{rel_type}")
    return f"relationship--{rel_uuid}"


def _to_dt(value) -> datetime.datetime | None:
    """Coerce SQLAlchemy/Python datetime to a tz-aware datetime that
    stix2 will accept. STIX 2.1 requires UTC, so naive datetimes get
    UTC slapped on."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=datetime.timezone.utc)
        return value
    return None


def _escape(s: str) -> str:
    """Escape a string for embedding in a STIX pattern literal."""
    return (s or "").replace("\\", "\\\\").replace("'", "\\'")
