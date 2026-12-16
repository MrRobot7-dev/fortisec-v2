"""Daily incident digest + immediate Critical alert email.

Two paths:

1. ``start_digest_worker()`` — async task started in the lifespan
   handler. Sleeps until the next configured UTC hour and sends one
   email summarising Critical / High incidents from the last 24h.

2. ``send_critical_alert(incident)`` — called from
   ``incident_manager`` when a new Critical incident is created.
   Rate-limited via Redis counter (max-per-hour shared across all
   recipients).

The digest is opt-in: ``digest_enabled=False`` (default) leaves
everything dormant — the worker still starts but returns immediately
each tick. For pilot deployments the operator sets
``digest_enabled=True`` + provides SMTP credentials and a recipient
list. No SMTP credentials → no send (warning logged).
"""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import smtplib
import ssl
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.database import AsyncSessionLocal
from app.db.models import Incident
from app.observability import metrics
from app.queue.redis_client import get_redis

logger = logging.getLogger("fortisec.digest")

_CRITICAL_ALERT_BUCKET_KEY = "fortisec:digest:critical_alert_count"


def _parse_recipients(raw: str) -> list[str]:
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x) for x in parsed if x]
    except json.JSONDecodeError:
        pass
    return [p.strip() for p in raw.split(",") if p.strip()]


def _send_email(
    subject: str,
    html_body: str,
    text_body: str,
    settings,
) -> bool:
    """Synchronous SMTP send. Returns True on success.

    Runs in a worker thread when invoked from async code so the event
    loop is not blocked on the SMTP handshake (~1-3 s typical).
    """
    recipients = _parse_recipients(settings.digest_recipients)
    if not recipients:
        logger.warning("Digest send skipped: no recipients configured")
        return False
    if not settings.digest_smtp_host:
        logger.warning("Digest send skipped: SMTP host not configured")
        return False

    msg = EmailMessage()
    msg["From"] = settings.digest_from_address
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        if settings.digest_smtp_use_tls:
            ctx = ssl.create_default_context()
            with smtplib.SMTP(settings.digest_smtp_host, settings.digest_smtp_port, timeout=10) as smtp:
                smtp.starttls(context=ctx)
                if settings.digest_smtp_username:
                    smtp.login(settings.digest_smtp_username, settings.digest_smtp_password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(settings.digest_smtp_host, settings.digest_smtp_port, timeout=10) as smtp:
                if settings.digest_smtp_username:
                    smtp.login(settings.digest_smtp_username, settings.digest_smtp_password)
                smtp.send_message(msg)
    except Exception as exc:
        logger.error("Digest SMTP send failed: %s", exc, exc_info=True)
        metrics.incr("fortisec_digest_send_failures_total")
        return False

    metrics.incr("fortisec_digest_send_total")
    return True


async def _query_digest_window(db: AsyncSession, hours: int = 24):
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(hours=hours)
    stmt = (
        select(Incident)
        .where(
            Incident.last_seen >= cutoff,
            Incident.severity.in_(("Critical", "High")),
        )
        .order_by(Incident.last_seen.desc())
        .limit(200)
    )
    return (await db.execute(stmt)).scalars().all()


def _render_digest(incidents) -> tuple[str, str]:
    """Returns (html_body, text_body)."""
    by_severity = {"Critical": [], "High": []}
    for inc in incidents:
        by_severity.setdefault(inc.severity, []).append(inc)

    crit_n = len(by_severity["Critical"])
    high_n = len(by_severity["High"])

    text_lines = [
        "FortiSec EDR — Daily Digest",
        f"Window: last 24h (until {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')})",
        "",
        f"Critical: {crit_n}",
        f"High:     {high_n}",
        "",
    ]
    for sev in ("Critical", "High"):
        rows = by_severity[sev]
        if not rows:
            continue
        text_lines.append(f"-- {sev} --")
        for inc in rows[:50]:
            text_lines.append(
                f"  [{inc.last_seen.strftime('%H:%M')}] {inc.rule_name} "
                f"score={inc.risk_score:.0f} agent={inc.agent_id}"
            )
        text_lines.append("")

    rows_html = []
    for sev in ("Critical", "High"):
        for inc in by_severity[sev][:50]:
            rows_html.append(
                f"<tr><td>{inc.last_seen.strftime('%H:%M')}</td>"
                f"<td><b>{inc.severity}</b></td>"
                f"<td>{inc.rule_name}</td>"
                f"<td>{inc.risk_score:.0f}</td>"
                f"<td>{inc.agent_id}</td></tr>"
            )
    html = (
        "<h2>FortiSec EDR — Daily Digest</h2>"
        f"<p>Window: last 24h (until "
        f"{datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')})</p>"
        f"<p><b>Critical:</b> {crit_n} &nbsp; <b>High:</b> {high_n}</p>"
        "<table border='1' cellpadding='6' cellspacing='0'>"
        "<tr><th>Time</th><th>Severity</th><th>Rule</th><th>Score</th><th>Agent</th></tr>"
        + "".join(rows_html)
        + "</table>"
    )
    return html, "\n".join(text_lines)


async def _run_digest_once() -> bool:
    settings = get_settings()
    async with AsyncSessionLocal() as db:
        incidents = await _query_digest_window(db, hours=24)
    html, text = _render_digest(incidents)
    subject = (
        f"FortiSec digest — {len([i for i in incidents if i.severity == 'Critical'])} "
        f"Critical / {len([i for i in incidents if i.severity == 'High'])} High in last 24h"
    )
    return await asyncio.to_thread(_send_email, subject, html, text, settings)


async def start_digest_worker() -> None:
    """Background task: send a digest each day at the configured UTC hour."""
    settings = get_settings()
    while True:
        try:
            if not settings.digest_enabled:
                await asyncio.sleep(3600)
                continue
            now = datetime.datetime.utcnow()
            target = now.replace(
                hour=settings.digest_send_hour_utc, minute=0, second=0, microsecond=0
            )
            if target <= now:
                target = target + datetime.timedelta(days=1)
            sleep_for = max(60, (target - now).total_seconds())
            logger.info(
                "Digest worker: sleeping %.0fs until %s",
                sleep_for, target.strftime("%Y-%m-%d %H:%M UTC"),
            )
            await asyncio.sleep(sleep_for)
            await _run_digest_once()
        except asyncio.CancelledError:
            logger.info("Digest worker shutting down")
            return
        except Exception as exc:
            logger.error("Digest worker error: %s", exc, exc_info=True)
            await asyncio.sleep(300)


async def send_critical_alert(incident) -> bool:
    """Immediate one-line Critical alert. Rate-limited via Redis.

    Returns True if email was sent, False if disabled or throttled.
    """
    settings = get_settings()
    if not settings.critical_alert_enabled:
        return False
    try:
        redis = await get_redis()
        bucket = datetime.datetime.utcnow().strftime("%Y%m%d%H")
        key = f"{_CRITICAL_ALERT_BUCKET_KEY}:{bucket}"
        count = await redis.incr(key)
        if count == 1:
            await redis.expire(key, 3700)
        if count > settings.critical_alert_max_per_hour:
            metrics.incr("fortisec_critical_alerts_throttled_total")
            return False
    except Exception as exc:
        logger.warning("Critical-alert rate-limit check failed: %s", exc)

    subject = (
        f"[FortiSec CRITICAL] {incident.rule_name} on {incident.agent_id} "
        f"(score={int(incident.risk_score)})"
    )
    text = (
        f"Critical incident at {incident.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n"
        f"Rule:    {incident.rule_name}\n"
        f"Agent:   {incident.agent_id}\n"
        f"Score:   {incident.risk_score:.0f}\n"
        f"MITRE:   {incident.mitre_tactic} / {incident.mitre_technique}\n"
        f"\nDashboard: /incidents/{incident.id}\n"
    )
    html = (
        "<h3 style='color:#c00'>FortiSec — Critical incident</h3>"
        f"<p><b>Rule:</b> {incident.rule_name}<br>"
        f"<b>Agent:</b> {incident.agent_id}<br>"
        f"<b>Score:</b> {incident.risk_score:.0f}<br>"
        f"<b>MITRE:</b> {incident.mitre_tactic} / {incident.mitre_technique}<br>"
        f"<b>When:</b> {incident.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}</p>"
        f"<p><a href='/incidents/{incident.id}'>Open incident</a></p>"
    )
    return await asyncio.to_thread(_send_email, subject, html, text, settings)
