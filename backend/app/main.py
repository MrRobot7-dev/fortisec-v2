"""
FortiSec v2 — Main application.
Steps 7-12: Full async pipeline with detection workers.
"""

import asyncio
import json
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text

from app.config import get_settings
from app.db.database import Base, engine, AsyncSessionLocal
from app.db.models import User
from app.auth.jwt import hash_password
from app.api.v1.router import api_router
from app.queue.redis_client import get_redis, close_redis
from app.detection.registry import discover_rules
from app.detection.worker import start_detection_worker
from app.detection.correlation.registry import discover_correlation_rules
from app.detection.correlation.worker import start_correlation_worker
from app.services.agent_monitor import start_agent_monitor
from app.services.ioc_service import load_cache as load_ioc_cache
from app.services.ioc_feeds import start_feed_ingester
from app.services.ioc_expiry import start_ioc_expiry_sweeper
from app.services.retention import start_retention_sweeper
from app.services.digest import start_digest_worker
from app.security.startup_checks import check_security_posture
from app.observability.logging import setup_logging
from app.observability import metrics as backend_metrics

settings = get_settings()
logger = logging.getLogger("fortisec")

# Initialize structured logging before anything else
setup_logging()


async def seed_default_users():
    """Create default admin/analyst/viewer demo users if missing."""
    DEFAULT_USERS = [
        ("admin@fortisec.local",   "admin",   "admin",   "System Administrator"),
        ("analyst@fortisec.local", "analyst", "analyst", "SOC Analyst"),
        ("viewer@fortisec.local",  "viewer",  "viewer",  "Read-Only Viewer"),
    ]
    async with AsyncSessionLocal() as db:
        for email, password, role, full_name in DEFAULT_USERS:
            result = await db.execute(select(User).where(User.email == email))
            if result.scalar_one_or_none():
                continue
            db.add(User(
                email=email,
                password_hash=hash_password(password),
                full_name=full_name,
                role=role,
            ))
            print(f"  Created default {role}: {email} / {password}")
        await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    print(f"\n{'='*50}")
    print(f"  {settings.app_name} v{settings.app_version}")
    print(f"  Environment: {settings.environment}")
    print(f"{'='*50}")

    # ── Create tables ────────────────────────────────────
    from app.db import models  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with engine.connect() as conn:
        result = await conn.execute(text(
            "SELECT COUNT(*) FROM information_schema.tables "
            "WHERE table_schema = 'public'"
        ))
        print(f"  Database: {result.scalar()} tables")

    # ── Seed default users (admin / analyst / viewer) ────
    await seed_default_users()

    # ── Security posture check (Phase 6) ─────────────────
    # In production this REFUSES to start with the default JWT secret
    # or any default seeded password. In other environments it warns.
    await check_security_posture(settings)

    # ── Redis ────────────────────────────────────────────
    try:
        redis = await get_redis()
        await redis.ping()
        stream_len = await redis.xlen(settings.redis_event_stream)
        print(f"  Redis: connected (stream length={stream_len})")
    except Exception as e:
        print(f"  Redis: FAILED — {e}")

    # ── Hydrate IOC cache ────────────────────────────────
    try:
        ioc_counts = await load_ioc_cache()
        total_iocs = sum(ioc_counts.values())
        print(f"  IOC cache: {total_iocs} indicators loaded")
    except Exception as e:
        print(f"  IOC cache: FAILED — {e}")

    # ── Discover detection rules ─────────────────────────
    rules = discover_rules()
    rule_names = [r.name for r in rules]
    print(f"  Detection rules: {len(rules)} loaded")
    for name in rule_names:
        print(f"    - {name}")

    # ── Discover correlation rules ───────────────────────
    correlation_rules = discover_correlation_rules()
    print(f"  Correlation rules: {len(correlation_rules)} loaded")
    for cr in correlation_rules:
        print(f"    - {cr.name}")

    # ── Start detection workers ──────────────────────────
    workers = []
    for i in range(settings.detection_worker_count):
        task = asyncio.create_task(start_detection_worker(i))
        workers.append(task)
    print(f"  Detection workers: {settings.detection_worker_count} started")

    # ── Start correlation worker ─────────────────────────
    correlation_task = asyncio.create_task(start_correlation_worker())
    workers.append(correlation_task)
    print(
        f"  Correlation worker: started "
        f"(every {settings.correlation_worker_interval_seconds}s, "
        f"window {settings.correlation_window_minutes}m)"
    )

    # ── Start agent liveness monitor ─────────────────────
    monitor_task = asyncio.create_task(start_agent_monitor())
    workers.append(monitor_task)
    print(f"  Agent monitor: started")

    # ── Start OSS threat-intel feed ingester ─────────────
    feed_task = asyncio.create_task(start_feed_ingester())
    workers.append(feed_task)
    print(f"  IOC feed ingester: started (refreshes every 6h)")

    # ── Start IOC expiry sweeper ─────────────────────────
    expiry_task = asyncio.create_task(start_ioc_expiry_sweeper())
    workers.append(expiry_task)
    print(f"  IOC expiry sweeper: started (every 1h)")

    # ── Start retention sweeper (Phase 6) ────────────────
    # Hourly DELETE for events / audit_logs / completed commands
    # older than the configured retention windows. Incidents and
    # AttackChains are NEVER auto-deleted.
    retention_task = asyncio.create_task(start_retention_sweeper())
    workers.append(retention_task)
    print(
        f"  Retention sweeper: started "
        f"(events={settings.retention_events_days}d, "
        f"audit={settings.retention_audit_days}d, "
        f"commands={settings.retention_completed_commands_days}d)"
    )

    # ── Start daily digest worker (Phase 7) ──────────────
    # No-op tick when disabled. With digest_enabled=True it sleeps
    # until digest_send_hour_utc and emails Critical/High summary.
    digest_task = asyncio.create_task(start_digest_worker())
    workers.append(digest_task)
    if settings.digest_enabled:
        print(
            f"  Digest worker: enabled "
            f"(daily at {settings.digest_send_hour_utc:02d}:00 UTC)"
        )
    else:
        print(f"  Digest worker: started (disabled by config)")

    # ── Routes ───────────────────────────────────────────
    routes = [r.path for r in app.routes if hasattr(r, "methods")]
    print(f"  Routes: {len(routes)} endpoints")

    print(f"{'='*50}")
    print(f"  Ready — http://localhost:8000/docs")
    print(f"{'='*50}\n")

    yield

    # ── Shutdown ─────────────────────────────────────────
    for task in workers:
        task.cancel()
    await close_redis()
    await engine.dispose()
    print("Shutdown complete")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

# ── CORS ─────────────────────────────────────────────────────
cors_origins = json.loads(settings.cors_origins)
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── API routes ───────────────────────────────────────────────
app.include_router(api_router)

# ── HTML page routes ─────────────────────────────────────────
from app.views import router as views_router
app.include_router(views_router)

# ── Static files ─────────────────────────────────────────────
from fastapi.staticfiles import StaticFiles
app.mount("/static", StaticFiles(directory="app/static"), name="static")

# ── Health check ─────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health():
    """Enriched liveness probe. Reports DB + Redis status, queue depth,
    and worker liveness so external uptime monitors can distinguish
    "process is up but not processing events" from full health.

    Always returns 200 — the JSON body carries pass/degraded/fail per
    subsystem. An external monitor decides what to escalate on. Total
    cost: 2 round-trips (DB ping + Redis ping)."""
    import time as _time

    out: dict = {
        "status": "ok",
        "version": settings.app_version,
        "uptime_seconds": int(backend_metrics.uptime_seconds()),
        "components": {},
    }

    # --- Postgres ---
    db_start = _time.time()
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        out["components"]["postgres"] = {
            "status": "ok",
            "latency_ms": int((_time.time() - db_start) * 1000),
        }
    except Exception as exc:
        out["status"] = "degraded"
        out["components"]["postgres"] = {"status": "fail", "error": str(exc)[:200]}

    # --- Redis + queue depth ---
    redis_start = _time.time()
    try:
        redis = await get_redis()
        await redis.ping()
        stream_len = await redis.xlen(settings.redis_event_stream)
        out["components"]["redis"] = {
            "status": "ok",
            "latency_ms": int((_time.time() - redis_start) * 1000),
            "stream_depth": int(stream_len),
        }
        backend_metrics.set_gauge(
            "fortisec_redis_stream_depth",
            float(stream_len),
            labels={"stream": settings.redis_event_stream},
        )
    except Exception as exc:
        out["status"] = "degraded"
        out["components"]["redis"] = {"status": "fail", "error": str(exc)[:200]}

    # --- Detection worker liveness ---
    # Compare against the last-tick gauge set inside start_detection_worker.
    last_tick = None
    with backend_metrics._lock:
        for (mname, _), v in backend_metrics._gauges.items():
            if mname == "fortisec_detection_worker_last_tick_ts":
                last_tick = max(last_tick or 0, v)
    if last_tick is None:
        out["components"]["detection_worker"] = {"status": "unknown"}
    else:
        age = _time.time() - last_tick
        out["components"]["detection_worker"] = {
            "status": "ok" if age < 60 else "stalled",
            "last_tick_age_seconds": int(age),
        }
        if age >= 60:
            out["status"] = "degraded"

    return out


@app.get("/metrics", tags=["System"])
async def prometheus_metrics():
    """Prometheus exposition endpoint.

    Hand-rolled text format — no prometheus-client dep. Counters and
    gauges live in app.observability.metrics (process-local; reset on
    restart, sufficient for single-instance pilot)."""
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(
        content=backend_metrics.render_prometheus(),
        media_type="text/plain; version=0.0.4",
    )