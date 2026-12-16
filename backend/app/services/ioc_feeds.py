"""
OSS threat intelligence feed ingester.

Pulls IOCs from public abuse.ch feeds (URLhaus, ThreatFox) every
FEED_REFRESH_HOURS hours and bulk-upserts them into the iocs table.

Feeds used (no API key required):
  - URLhaus recent CSV: malware distribution URLs (~10K active)
  - ThreatFox recent JSON: hashes/IPs/domains from active samples

Each feed source is tagged in the `source` column so analysts can
filter or trust/distrust feeds individually.
"""

import asyncio
import csv
import datetime
import io
import logging
import re
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.db.database import AsyncSessionLocal
from app.db.models import IOC
from app.services.ioc_service import load_cache

logger = logging.getLogger("fortisec.ioc_feeds")

FEED_REFRESH_HOURS = 6
URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
THREATFOX_JSON_URL = "https://threatfox.abuse.ch/export/json/recent/"

# Default expiry: feed IOCs go stale after 30 days unless refreshed.
DEFAULT_EXPIRY_DAYS = 30

# Limits per fetch — keep DB inserts bounded so a runaway feed can't OOM
MAX_PER_FEED = 5000

_HASH_RE = re.compile(r"^[a-fA-F0-9]+$")
_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.IGNORECASE)


def _classify(value: str) -> str | None:
    """Identify whether a value is a sha256, md5, ip, or domain."""
    v = value.strip().lower()
    if not v:
        return None
    if _IP_RE.match(v):
        return "ip"
    if _HASH_RE.match(v):
        if len(v) == 64:
            return "sha256"
        if len(v) == 32:
            return "md5"
        return None
    if _DOMAIN_RE.match(v):
        return "domain"
    return None


async def _fetch_urlhaus() -> list[dict]:
    """
    Pull URLhaus recent CSV. Each row is a malware distribution URL;
    we extract the host (domain) from the URL field.
    """
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(URLHAUS_CSV_URL)
        resp.raise_for_status()
        text = resp.text

    iocs: list[dict] = []
    # URLhaus CSV has comment header lines starting with '#'
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    if not lines:
        return iocs

    reader = csv.reader(lines, quotechar='"')
    for row in reader:
        if len(row) < 3:
            continue
        url = row[2].strip().strip('"')
        try:
            host = urlparse(url).hostname
        except Exception:
            host = None
        if not host:
            continue
        ioc_type = _classify(host)
        if not ioc_type:
            continue
        iocs.append({
            "ioc_type": ioc_type,
            "value": host.lower(),
            "severity": "High",
            "source": "urlhaus",
            "description": f"Malware distribution host (URLhaus URL: {url[:200]})",
        })
        if len(iocs) >= MAX_PER_FEED:
            break

    return iocs


async def _fetch_threatfox() -> list[dict]:
    """
    Pull ThreatFox recent JSON. Returns indicators of types:
    sha256_hash, md5_hash, ip:port, domain, url.
    """
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(THREATFOX_JSON_URL)
        resp.raise_for_status()
        data = resp.json()

    iocs: list[dict] = []

    # ThreatFox returns a dict keyed by date; values are lists of entries.
    # Flatten then iterate.
    entries: list[dict] = []
    if isinstance(data, dict):
        for v in data.values():
            if isinstance(v, list):
                entries.extend(v)
    elif isinstance(data, list):
        entries = data

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_type = (entry.get("ioc_type") or "").lower()
        raw_value = (entry.get("ioc_value") or "").strip()
        if not raw_value:
            continue

        # Map ThreatFox types to ours
        ioc_type = None
        value = raw_value

        if raw_type == "sha256_hash":
            ioc_type = "sha256"
        elif raw_type == "md5_hash":
            ioc_type = "md5"
        elif raw_type == "domain":
            ioc_type = "domain"
        elif raw_type in ("ip:port", "ip"):
            # Strip :port if present
            value = value.split(":", 1)[0]
            ioc_type = "ip"
        elif raw_type == "url":
            try:
                value = urlparse(raw_value).hostname or ""
            except Exception:
                value = ""
            ioc_type = "domain" if value else None
        else:
            continue

        if not ioc_type or not value:
            continue
        # Validate against our regexes
        if _classify(value) != ioc_type:
            continue

        malware = entry.get("malware_printable") or entry.get("malware") or "unknown"
        iocs.append({
            "ioc_type": ioc_type,
            "value": value.lower(),
            "severity": "High",
            "source": "threatfox",
            "description": f"ThreatFox: {malware}",
        })
        if len(iocs) >= MAX_PER_FEED:
            break

    return iocs


async def _bulk_upsert(iocs: list[dict]) -> tuple[int, int]:
    """
    Insert or update IOCs in batches, using PostgreSQL's ON CONFLICT
    to skip duplicates while refreshing expires_at and last_seen.
    Returns (inserted_count, updated_count).
    """
    if not iocs:
        return (0, 0)

    now = datetime.datetime.utcnow()
    expires_at = now + datetime.timedelta(days=DEFAULT_EXPIRY_DAYS)

    # Deduplicate within the same feed batch (unique on (ioc_type, value))
    seen = set()
    rows = []
    for ioc in iocs:
        key = (ioc["ioc_type"], ioc["value"])
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            **ioc,
            "first_seen": now,
            "last_seen": now,
            "expires_at": expires_at,
            "is_active": True,
            "hit_count": 0,
        })

    inserted = 0
    updated = 0
    BATCH = 500

    async with AsyncSessionLocal() as db:
        for i in range(0, len(rows), BATCH):
            chunk = rows[i:i + BATCH]
            stmt = pg_insert(IOC).values(chunk)
            # On conflict (same ioc_type + value already exists), refresh
            # expiry and re-activate, but preserve hit_count and first_seen.
            stmt = stmt.on_conflict_do_update(
                index_elements=["ioc_type", "value"],
                set_={
                    "last_seen": stmt.excluded.last_seen,
                    "expires_at": stmt.excluded.expires_at,
                    "is_active": True,
                    "source": stmt.excluded.source,
                    "description": stmt.excluded.description,
                },
            )
            result = await db.execute(stmt)
            # rowcount counts both inserts and updates here; we treat all
            # as "processed" since on_conflict_do_update doesn't distinguish.
            inserted += result.rowcount or 0

        await db.commit()

    return (inserted, updated)


async def refresh_feeds_once() -> dict:
    """One pass: fetch every feed, upsert, rehydrate cache. Returns counts."""
    summary = {}

    for name, fetcher in (("urlhaus", _fetch_urlhaus), ("threatfox", _fetch_threatfox)):
        try:
            logger.info(f"Fetching {name} feed...")
            iocs = await fetcher()
            inserted, _ = await _bulk_upsert(iocs)
            summary[name] = {"fetched": len(iocs), "upserted": inserted}
            logger.info(f"{name}: {len(iocs)} fetched, {inserted} upserted")
        except Exception as exc:
            logger.error(f"{name} feed failed: {exc}")
            summary[name] = {"error": str(exc)}

    # Rebuild Redis cache so the new IOCs are queryable immediately
    try:
        await load_cache()
    except Exception as exc:
        logger.error(f"Cache reload after feed refresh failed: {exc}")

    return summary


async def start_feed_ingester():
    """Background loop — runs every FEED_REFRESH_HOURS hours."""
    interval_seconds = FEED_REFRESH_HOURS * 3600

    # Initial fetch on startup, but defer 30s so the app can finish booting
    await asyncio.sleep(30)

    while True:
        try:
            logger.info("Starting IOC feed refresh")
            summary = await refresh_feeds_once()
            logger.info(f"IOC feed refresh complete: {summary}")
        except asyncio.CancelledError:
            logger.info("IOC feed ingester stopped")
            raise
        except Exception as exc:
            logger.error(f"Feed ingester sweep failed: {exc}")

        await asyncio.sleep(interval_seconds)
