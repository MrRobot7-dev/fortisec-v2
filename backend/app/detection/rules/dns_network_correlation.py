"""
DNS ↔ Network Correlation — bridges Sysmon Event 22 (DNS Query) and
Sysmon Event 3 (Network Connection) so domain-based IOC matching fires
on real outbound traffic.

THE GAP IT FILLS
----------------
Sysmon Event 3 carries source/destination IP + port but **no domain
name** — the kernel hook sits below the resolver.

Sysmon Event 22 carries the domain queried but **no resulting socket**
— it sees the query, not the subsequent TCP connection.

Each event alone is half the picture. A domain IOC ("evil.example.com")
will only match Event 22; an IP IOC will only match Event 3. Without
correlation, an attacker who uses a low-reputation domain that resolves
to a benign IP (cloud-hosted, CDN-backed) walks past the IOC subsystem.

WHAT THIS RULE DOES
-------------------
On every Sysmon Event 22:
    For each IP in QueryResults (parsed by the agent into ``resolved_ip``
    plus the raw ``query_results`` string), SET
    ``fortisec:dns:<agent>:<ip>`` = <query_name>   TTL 300 s

On every Sysmon Event 3:
    Look up ``fortisec:dns:<agent>:<destination_ip>``. If present,
    enrich the event in flight (``destination_domain`` field) so the
    IOC matcher's ``DOMAIN_FIELDS`` check fires on the resolved domain.

This rule does NOT raise an incident of its own — it is an
**enrichment** rule. The IOC matcher (which runs in the same detection
pipeline) sees the enriched event and produces the actual incident.

(Phase 4's correlation engine layers a second pattern on top of this:
multiple connections to IPs that all resolved from the same low-rep
domain in a short window.)
"""
from __future__ import annotations

import re
from typing import Any

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.redis_keys import dns_resolve_key


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _ips_from_query_results(query_results: str) -> list[str]:
    """Pull every IPv4 candidate from a Sysmon QueryResults string.

    Sysmon writes results as semicolon-delimited records like::

        type:  5 cdn.example.com;type:  1 1.2.3.4;type:  1 1.2.3.5;

    The agent already extracts the FIRST IPv4 into ``resolved_ip``; this
    helper pulls all of them so each is keyed for later lookup.
    """
    if not query_results:
        return []
    seen = []
    for m in _IPV4_RE.finditer(query_results):
        ip = m.group(0)
        # Cheap sanity: each octet ≤ 255 (regex doesn't enforce).
        if all(0 <= int(o) <= 255 for o in ip.split(".")):
            if ip not in seen:
                seen.append(ip)
    return seen


class DNSNetworkCorrelationRule(DetectionRule):

    @property
    def name(self) -> str:
        return "DNS ↔ Network Correlation"

    @property
    def description(self) -> str:
        return (
            "Stores DNS → IP mappings and enriches outbound Sysmon network "
            "events with the resolving domain so domain IOCs fire on traffic"
        )

    @property
    def event_types(self) -> list[str]:
        # Need every EventLog event so we can inspect Sysmon IDs 22 and 3.
        return ["EventLog"]

    _TTL_SECONDS = 300

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details: dict[str, Any] = event.get("details") or {}
        eid = details.get("event_id")

        if eid == 22:
            await self._record_resolution(details, context)
            return None

        if eid == 3:
            await self._enrich_connection(details, context)
            return None

        return None

    # --- Event 22 (DNS Query) -------------------------------------------

    async def _record_resolution(self, details: dict[str, Any],
                                  context: DetectionContext) -> None:
        query_name = (details.get("query_name") or details.get("domain") or "").strip().lower()
        if not query_name:
            return

        ips: list[str] = []
        primary = details.get("resolved_ip")
        if isinstance(primary, str) and primary:
            ips.append(primary)
        ips.extend(_ips_from_query_results(details.get("query_results") or ""))
        # De-dupe preserving order.
        seen: set[str] = set()
        ips = [ip for ip in ips if not (ip in seen or seen.add(ip))]

        if not ips:
            return

        try:
            redis = context.redis_client
            for ip in ips:
                key = dns_resolve_key(context.agent_id, ip)
                await redis.set(key, query_name, ex=self._TTL_SECONDS)
        except Exception:
            # Enrichment is best-effort. If Redis is down the IOC matcher
            # still works on whatever fields are present — we simply
            # forfeit the domain↔ip linkage for this connection.
            pass

    # --- Event 3 (Network Connection) -----------------------------------

    async def _enrich_connection(self, details: dict[str, Any],
                                  context: DetectionContext) -> None:
        # If the connection already carries a domain (some configs include
        # DestinationHostname), do nothing — the IOC matcher will pick it
        # up via the existing `destination_domain` field.
        if details.get("destination_domain"):
            return

        dst_ip = details.get("destination_ip")
        if not isinstance(dst_ip, str) or not dst_ip:
            return

        try:
            redis = context.redis_client
            key = dns_resolve_key(context.agent_id, dst_ip)
            domain = await redis.get(key)
        except Exception:
            return

        if not domain:
            return
        if isinstance(domain, (bytes, bytearray)):
            domain = domain.decode("utf-8", errors="replace")

        # Mutate the event in-flight so downstream rules in the same
        # evaluation cycle (notably IOCMatchRule) see the new field.
        details["destination_domain"] = domain
        details["domain_enriched_from"] = "dns_event_22_cache"
