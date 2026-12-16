"""
HTML page routes — serves Jinja2 templates with JWT auth protection.

Separation of concerns:
  - app/api/v1/*.py  → JSON API endpoints (consumed by frontend JS + agents)
  - app/views.py     → HTML page routes (consumed by browser, return templates)

Auth model for pages:
  The JWT token is stored in a cookie (set by the login page JS).
  Each page route reads the cookie, decodes the JWT, and redirects
  to /login if invalid. This is different from the API routes which
  use the Authorization header.
"""

import datetime
import json
import logging
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select, func

from app.config import get_settings
from app.db.database import AsyncSessionLocal
from app.db.models import (
    Agent, Event, Incident, IncidentEvent, IOC, Command, User,
    AttackChain, AttackChainIncident, Suppression,
)

from app.auth.jwt import decode_token

settings = get_settings()
templates = Jinja2Templates(directory="app/templates")
logger = logging.getLogger("fortisec.views")

router = APIRouter()


# ── Dashboard helpers ────────────────────────────────────────

async def _compute_timeline_24h(db, user=None) -> dict:
    """24-hour incident timeline grouped by hour and severity.

    Uses PostgreSQL date_trunc('hour', ...) returning a datetime,
    matched against Python-constructed datetime keys.
    """
    now = datetime.datetime.utcnow()
    cutoff = now - datetime.timedelta(hours=24)

    # 24 empty buckets keyed by hour-truncated datetime (oldest → newest)
    slots = []
    bucket = {}
    for i in range(23, -1, -1):
        slot_dt = (now - datetime.timedelta(hours=i)).replace(minute=0, second=0, microsecond=0)
        slots.append(slot_dt)
        bucket[slot_dt] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    h_expr = func.date_trunc("hour", Incident.last_seen)
    cnt_expr = func.count(Incident.id)

    try:
        query = select(h_expr.label("h"), Incident.severity, cnt_expr.label("cnt"))
        query = query.where(Incident.last_seen >= cutoff)
        query = query.group_by(h_expr, Incident.severity)

        rows = (await db.execute(query)).all()

        matched = 0
        for row in rows:
            if row.h in bucket and row.severity in bucket[row.h]:
                bucket[row.h][row.severity] = row.cnt
                matched += 1
        logger.info(f"Timeline: {len(rows)} grouped rows, {matched} matched into buckets")
    except Exception as exc:
        logger.error(f"Timeline query failed: {exc}", exc_info=True)

    return {
        "critical": [bucket[s]["Critical"] for s in slots],
        "high":     [bucket[s]["High"]     for s in slots],
        "medium":   [bucket[s]["Medium"]   for s in slots],
        "low":      [bucket[s]["Low"]      for s in slots],
    }


async def _compute_top_rules(db, limit: int = 6, user=None) -> list[dict]:
    """Top detection rules by incident count, last 30 days."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=30)
    cnt_expr = func.count(Incident.id)
    try:
        query = select(Incident.rule_name, cnt_expr.label("cnt"))
        query = query.where(Incident.last_seen >= cutoff)
        query = query.group_by(Incident.rule_name).order_by(cnt_expr.desc()).limit(limit)

        rows = (await db.execute(query)).all()
        result = [{"rule": r.rule_name, "count": r.cnt} for r in rows]
        logger.info(f"Top rules: {len(result)} rules computed")
        return result
    except Exception as exc:
        logger.error(f"Top-rules query failed: {exc}", exc_info=True)
        return []


async def _compute_tactic_breakdown(db, user=None) -> dict:
    """Incident counts grouped by MITRE tactic, last 30 days."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=30)
    cnt_expr = func.count(Incident.id)
    try:
        query = select(Incident.mitre_tactic, cnt_expr.label("cnt"))
        query = query.where(
            Incident.last_seen >= cutoff,
            Incident.mitre_tactic.is_not(None),
        )
        query = query.group_by(Incident.mitre_tactic).order_by(cnt_expr.desc())

        rows = (await db.execute(query)).all()
        result = {r.mitre_tactic: r.cnt for r in rows}
        logger.info(f"Tactic breakdown: {len(result)} tactics computed")
        return result
    except Exception as exc:
        logger.error(f"Tactic-breakdown query failed: {exc}", exc_info=True)
        return {}


# ── Auth helper for page routes ──────────────────────────────

def get_user_from_cookie(request: Request) -> dict | None:
    """
    Read JWT from cookie, decode it, return user info dict.
    Returns None if cookie is missing or token is invalid.
    """
    token = request.cookies.get("fortisec_token")
    if not token:
        return None
    payload = decode_token(token)
    if not payload or payload.get("type") != "access":
        return None
    return {"email": payload.get("sub"), "role": payload.get("role")}


def require_auth(request: Request):
    """Check auth, return user dict or None."""
    return get_user_from_cookie(request)


def _viewer_agent_filter(query, user):
    return query


def _viewer_agent_join_filter(query, user, target_agent_id):
    return query


async def get_critical_count() -> int:
    """Get critical incident count for the sidebar badge."""
    async with AsyncSessionLocal() as db:
        return (await db.execute(
            select(func.count(Incident.id)).where(Incident.severity == "Critical")
        )).scalar() or 0


# ── Login page ───────────────────────────────────────────────

@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Serve the login page. If already authenticated, redirect to dashboard."""
    user = get_user_from_cookie(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request})


@router.get("/logout")
async def logout():
    """Clear the auth cookie and redirect to login."""
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("fortisec_token")
    return response


# ── Dashboard ────────────────────────────────────────────────

@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    async with AsyncSessionLocal() as db:
        total_agents = (await db.execute(
            _viewer_agent_filter(select(func.count(Agent.id)), user)
        )).scalar() or 0
        total_incidents = (await db.execute(
            _viewer_agent_join_filter(select(func.count(Incident.id)), user, Incident.agent_id)
        )).scalar() or 0

        critical_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Critical"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        open_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.status == "Open"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        high_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "High"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        medium_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Medium"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        low_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Low"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        one_hour_ago = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
        events_last_hour = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Event.id)).where(Event.timestamp >= one_hour_ago),
                user,
                Event.agent_id,
            )
        )).scalar() or 0

        incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(Incident).order_by(Incident.last_seen.desc()).limit(20),
                user,
                Incident.agent_id,
            )
        )).scalars().all()

        # ── Chart datasets (helpers handle their own errors) ──────
        timeline = await _compute_timeline_24h(db, user)
        top_rules = await _compute_top_rules(db, limit=6, user=user)
        tactic_breakdown = await _compute_tactic_breakdown(db, user)

    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "total_agents": total_agents,
        "total_incidents": total_incidents,
        "critical_incidents": critical_incidents,
        "open_incidents": open_incidents,
        "high_incidents": high_incidents,
        "medium_incidents": medium_incidents,
        "low_incidents": low_incidents,
        "events_last_hour": events_last_hour,
        "incidents": incidents,
        "timeline_data": json.dumps(timeline),
        "top_rules_data": json.dumps(top_rules),
        "tactic_data": json.dumps(tactic_breakdown),
    })


# ── Incidents page ───────────────────────────────────────────

@router.get("/incidents", response_class=HTMLResponse)
async def incidents_page(request: Request, technique: str | None = None):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    async with AsyncSessionLocal() as db:
        total_count = (await db.execute(
            _viewer_agent_join_filter(select(func.count(Incident.id)), user, Incident.agent_id)
        )).scalar() or 0
        critical_count = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Critical"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        query = select(Incident).order_by(Incident.last_seen.desc())
        query = _viewer_agent_join_filter(query, user, Incident.agent_id)
        if technique:
            query = query.where(Incident.mitre_technique == technique)

        incidents = (await db.execute(query)).scalars().all()

    return templates.TemplateResponse("incidents.html", {
        "request": request,
        "user": user,
        "incidents": incidents,
        "critical_count": critical_count,
        "total_count": total_count,
        "critical_incidents": critical_count,  # for sidebar badge
        "technique_filter": technique,
    })


# ── Attack Chains page ───────────────────────────────────────

@router.get("/chains", response_class=HTMLResponse)
async def chains_page(
    request: Request,
    severity: str | None = None,
    status_filter: str | None = None,
):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    async with AsyncSessionLocal() as db:
        query = select(AttackChain).order_by(AttackChain.last_seen.desc())
        if severity:
            query = query.where(AttackChain.severity == severity)
        if status_filter:
            query = query.where(AttackChain.status == status_filter)
        query = query.limit(200)

        chains = (await db.execute(query)).scalars().all()

        # Per-chain incident counts in one query
        chain_ids = [c.id for c in chains]
        counts: dict = {}
        if chain_ids:
            count_rows = (await db.execute(
                select(
                    AttackChainIncident.chain_id,
                    func.count(AttackChainIncident.incident_id),
                )
                .where(AttackChainIncident.chain_id.in_(chain_ids))
                .group_by(AttackChainIncident.chain_id)
            )).all()
            counts = {cid: cnt for cid, cnt in count_rows}

        # Severity distribution chips
        total_count = len(chains)
        critical_chain_count = sum(1 for c in chains if c.severity == "Critical")

        critical_incidents = (await db.execute(
            select(func.count(Incident.id)).where(Incident.severity == "Critical")
        )).scalar() or 0

    return templates.TemplateResponse("chains.html", {
        "request": request,
        "user": user,
        "chains": chains,
        "incident_counts": counts,
        "total_count": total_count,
        "critical_chain_count": critical_chain_count,
        "critical_incidents": critical_incidents,
        "severity_filter": severity,
        "status_filter": status_filter,
    })


@router.get("/chains/{chain_id}", response_class=HTMLResponse)
async def chain_detail_page(request: Request, chain_id: str):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    async with AsyncSessionLocal() as db:
        chain = (await db.execute(
            select(AttackChain).where(AttackChain.id == chain_id)
        )).scalar_one_or_none()
        if not chain:
            return RedirectResponse(url="/chains", status_code=302)

        link_rows = (await db.execute(
            select(AttackChainIncident.role, Incident)
            .join(Incident, Incident.id == AttackChainIncident.incident_id)
            .where(AttackChainIncident.chain_id == chain.id)
            .order_by(Incident.first_seen.asc())
        )).all()
        chain_incidents = [
            {"role": row[0], "incident": row[1]} for row in link_rows
        ]

        critical_incidents = (await db.execute(
            select(func.count(Incident.id)).where(Incident.severity == "Critical")
        )).scalar() or 0

    return templates.TemplateResponse("chain_detail.html", {
        "request": request,
        "user": user,
        "chain": chain,
        "chain_incidents": chain_incidents,
        "critical_incidents": critical_incidents,
    })


# ── Events page ──────────────────────────────────────────────

@router.get("/events", response_class=HTMLResponse)
async def events_page(
    request: Request,
    page: int = 1,
    limit: int = 50,
    event_type: str | None = None,
):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    limit = min(max(limit, 1), 200)
    page = max(page, 1)
    offset = (page - 1) * limit

    async with AsyncSessionLocal() as db:
        query = select(Event)
        if event_type:
            query = query.where(Event.event_type == event_type)
        query = _viewer_agent_join_filter(query, user, Event.agent_id)

        total = (await db.execute(
            select(func.count()).select_from(query.subquery())
        )).scalar() or 0

        events = (await db.execute(
            query.order_by(Event.timestamp.desc()).offset(offset).limit(limit)
        )).scalars().all()

        # Sidebar badge — query actual count
        critical_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Critical"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

    return templates.TemplateResponse("events.html", {
        "request": request,
        "user": user,
        "events": events,
        "total": total,
        "page": page,
        "limit": limit,
        "event_type": event_type,
        "critical_incidents": critical_incidents,
    })


# ── Agents page ──────────────────────────────────────────────

@router.get("/agents", response_class=HTMLResponse)
async def agents_page(request: Request):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    async with AsyncSessionLocal() as db:
        query = select(Agent).order_by(Agent.last_heartbeat.desc())
        query = _viewer_agent_filter(query, user)
        agents = (await db.execute(query)).scalars().all()

        # Sidebar badge — query actual count
        critical_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Critical"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

    return templates.TemplateResponse("agents.html", {
        "request": request,
        "user": user,
        "agents": agents,
        "critical_incidents": critical_incidents,
    })


# ── IOC management page ─────────────────────────────────────

@router.get("/iocs", response_class=HTMLResponse)
async def iocs_page(
    request: Request,
    page: int = 1,
    limit: int = 50,
    ioc_type: str | None = None,
    source: str | None = None,
    q: str | None = None,
    sort: str = "last_seen",
):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    limit = min(max(limit, 10), 200)
    page = max(page, 1)
    offset = (page - 1) * limit

    async with AsyncSessionLocal() as db:
        # Build filtered query — same filters apply to count and to fetch
        base = select(IOC)
        if ioc_type and ioc_type in ("sha256", "md5", "ip", "domain"):
            base = base.where(IOC.ioc_type == ioc_type)
        if source:
            base = base.where(IOC.source == source)
        if q:
            base = base.where(IOC.value.ilike(f"%{q.lower()}%"))

        # Total filtered count for pagination + display
        filtered_total = (await db.execute(
            select(func.count()).select_from(base.subquery())
        )).scalar() or 0

        # Sort: hits (desc) | last_seen (desc, default) | value (asc)
        if sort == "hits":
            base = base.order_by(IOC.hit_count.desc(), IOC.last_seen.desc())
        elif sort == "value":
            base = base.order_by(IOC.value.asc())
        else:
            sort = "last_seen"
            base = base.order_by(IOC.last_seen.desc())

        iocs = (await db.execute(
            base.offset(offset).limit(limit)
        )).scalars().all()

        # Type counters (active only) — independent of filters, always full picture
        type_rows = (await db.execute(
            select(IOC.ioc_type, func.count(IOC.id))
            .where(IOC.is_active.is_(True))
            .group_by(IOC.ioc_type)
        )).all()
        by_type = {t: 0 for t in ("sha256", "md5", "ip", "domain")}
        for t, cnt in type_rows:
            by_type[t] = cnt

        # Distinct sources for the source filter dropdown
        source_rows = (await db.execute(
            select(IOC.source, func.count(IOC.id))
            .where(IOC.is_active.is_(True))
            .group_by(IOC.source)
            .order_by(func.count(IOC.id).desc())
        )).all()
        sources = [(s or "unknown", c) for s, c in source_rows]

        total_hits = (await db.execute(
            select(func.coalesce(func.sum(IOC.hit_count), 0))
        )).scalar() or 0

        critical_incidents = (await db.execute(
            select(func.count(Incident.id)).where(Incident.severity == "Critical")
        )).scalar() or 0

    stats_data = {
        "by_type": by_type,
        "total_active": sum(by_type.values()),
        "total_hits": total_hits,
    }

    total_pages = max(1, (filtered_total + limit - 1) // limit)
    showing_from = (offset + 1) if filtered_total > 0 else 0
    showing_to = min(offset + len(iocs), filtered_total)

    return templates.TemplateResponse("iocs.html", {
        "request": request,
        "user": user,
        "iocs": iocs,
        "stats": stats_data,
        "critical_incidents": critical_incidents,
        "sources": sources,
        # Pagination + filter state
        "filters": {
            "ioc_type": ioc_type or "",
            "source": source or "",
            "q": q or "",
            "sort": sort,
            "page": page,
            "limit": limit,
        },
        "filtered_total": filtered_total,
        "total_pages": total_pages,
        "showing_from": showing_from,
        "showing_to": showing_to,
    })


# ── MITRE ATT&CK Heatmap page ───────────────────────────────

@router.get("/mitre", response_class=HTMLResponse)
async def mitre_page(request: Request, days: int = 30):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    days = min(max(days, 1), 365)
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=days)

    from app.detection.mitre import MITRE_TECHNIQUES

    async with AsyncSessionLocal() as db:
        query = select(
            Incident.mitre_technique,
            Incident.severity,
            func.count(Incident.id).label("cnt"),
        )
        query = query.where(
            Incident.last_seen >= cutoff,
            Incident.mitre_technique.is_not(None),
        )
        query = _viewer_agent_join_filter(query, user, Incident.agent_id)
        query = query.group_by(Incident.mitre_technique, Incident.severity)

        rows = (await db.execute(query)).all()

        critical_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Critical"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

    SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    SEVERITY_INV = {v: k for k, v in SEVERITY_RANK.items()}

    by_technique: dict = {}
    for technique_id, severity, cnt in rows:
        if technique_id not in by_technique:
            by_technique[technique_id] = {"count": 0, "max_severity_rank": 0}
        by_technique[technique_id]["count"] += cnt
        rank = SEVERITY_RANK.get(severity, 0)
        if rank > by_technique[technique_id]["max_severity_rank"]:
            by_technique[technique_id]["max_severity_rank"] = rank

    techniques = []
    for tid, meta in MITRE_TECHNIQUES.items():
        agg = by_technique.get(tid, {"count": 0, "max_severity_rank": 0})
        techniques.append({
            "technique_id": tid,
            "technique_name": meta.get("technique"),
            "full_name": meta.get("name"),
            "tactic": meta.get("tactic"),
            "count": agg["count"],
            "max_severity": SEVERITY_INV.get(agg["max_severity_rank"]),
        })

    TACTIC_ORDER = [
        "Initial Access", "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
        "Collection", "Command and Control", "Exfiltration", "Impact",
    ]
    seen_tactics = {t["tactic"] for t in techniques}
    tactics = [t for t in TACTIC_ORDER if t in seen_tactics]
    for t in seen_tactics:
        if t not in tactics:
            tactics.append(t)

    data = {
        "window_days": days,
        "tactics": tactics,
        "techniques": techniques,
        "total_incidents": sum(t["count"] for t in techniques),
    }

    return templates.TemplateResponse("mitre.html", {
        "request": request,
        "user": user,
        "data": data,
        "critical_incidents": critical_incidents,
    })


# ── Agent Timeline page ─────────────────────────────────────

@router.get("/agents/{agent_id}/timeline", response_class=HTMLResponse)
async def agent_timeline_page(
    request: Request,
    agent_id: str,
    page: int = 1,
    limit: int = 100,
):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    limit = min(max(limit, 1), 500)
    page = max(page, 1)

    async with AsyncSessionLocal() as db:
        # Fetch agent
        agent = (await db.execute(
            select(Agent).where(Agent.id == agent_id)
        )).scalar_one_or_none()
        if not agent:
            return RedirectResponse(url="/agents", status_code=302)

        # Total events for this agent
        total = (await db.execute(
            select(func.count(Event.id)).where(Event.agent_id == agent_id)
        )).scalar() or 0

        # Fetch events page
        events = (await db.execute(
            select(Event)
            .where(Event.agent_id == agent_id)
            .order_by(Event.timestamp.desc())
            .offset((page - 1) * limit)
            .limit(limit)
        )).scalars().all()

        # Batch-load incident linkage
        event_ids = [e.id for e in events]
        incident_map = {}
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
                incident_map[row[0]] = {
                    "incident_id": row[1],
                    "severity": row[2],
                    "rule_name": row[3],
                }

        # Build template-friendly event list
        timeline_events = []
        for e in events:
            link = incident_map.get(e.id)
            timeline_events.append({
                "id": e.id,
                "timestamp": e.timestamp,
                "event_type": e.event_type,
                "event_id": e.event_id,
                "severity_score": e.severity_score,
                "details": e.details or {},
                "incident_id": link["incident_id"] if link else None,
                "incident_severity": link["severity"] if link else None,
                "incident_rule": link["rule_name"] if link else None,
            })

        critical_incidents = (await db.execute(
            _viewer_agent_join_filter(
                select(func.count(Incident.id)).where(Incident.severity == "Critical"),
                user,
                Incident.agent_id,
            )
        )).scalar() or 0

        # Recent commands targeting this agent
        recent_commands = (await db.execute(
            select(Command)
            .where(Command.agent_id == agent_id)
            .order_by(Command.created_at.desc())
            .limit(20)
        )).scalars().all()

    return templates.TemplateResponse("agent_timeline.html", {
        "request": request,
        "user": user,
        "agent": agent,
        "events": timeline_events,
        "total": total,
        "page": page,
        "limit": limit,
        "critical_incidents": critical_incidents,
        "recent_commands": recent_commands,
    })


# ── User management page (admin only) ───────────────────────

@router.get("/users", response_class=HTMLResponse)
async def users_page(request: Request):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    if user.get("role") != "admin":
        return templates.TemplateResponse(
            "forbidden.html",
            {"request": request, "user": user},
            status_code=403,
        )

    async with AsyncSessionLocal() as db:
        users = (await db.execute(
            select(User).order_by(User.created_at.desc())
        )).scalars().all()

    return templates.TemplateResponse("users.html", {
        "request": request,
        "user": user,
        "users": users,
    })


@router.get("/account", response_class=HTMLResponse)
async def account_page(request: Request):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    return templates.TemplateResponse("account.html", {
        "request": request,
        "user": user,
    })


# ── Suppressions page ───────────────────────────────────────

@router.get("/suppressions", response_class=HTMLResponse)
async def suppressions_page(request: Request):
    user = require_auth(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(Suppression).order_by(Suppression.created_at.desc()).limit(500)
            )
        ).scalars().all()
        critical_incidents = (await db.execute(
            select(func.count(Incident.id)).where(Incident.severity == "Critical")
        )).scalar() or 0

    return templates.TemplateResponse(
        "suppressions.html",
        {
            "request": request,
            "user": user,
            "suppressions": rows,
            "critical_incidents": critical_incidents,
        },
    )


# ── Root redirect ────────────────────────────────────────────

@router.get("/")
async def root():
    return RedirectResponse(url="/dashboard", status_code=302)
