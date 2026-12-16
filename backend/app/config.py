"""
FortiSec v2 — Centralized configuration.
Every setting comes from environment variables or the .env file.
No hardcoded secrets, URLs, or thresholds anywhere in the codebase.

Usage anywhere:
    from app.config import get_settings
    settings = get_settings()
    print(settings.database_url)
"""

from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # ── App ──────────────────────────────────────────────
    app_name: str = "FortiSec EDR"
    app_version: str = "2.0.0"
    debug: bool = False
    environment: str = "production"

    # ── Database ─────────────────────────────────────────
    database_url: str = "postgresql+asyncpg://fortisec:fortisec_dev@localhost:5432/fortisec"
    database_pool_size: int = 10
    database_max_overflow: int = 5

    # ── Redis ────────────────────────────────────────────
    redis_url: str = "redis://localhost:6379/0"
    redis_event_stream: str = "fortisec:events"
    redis_consumer_group: str = "detection-workers"

    # ── Auth ─────────────────────────────────────────────
    jwt_secret_key: str = "CHANGE-ME-IN-PRODUCTION"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60
    jwt_refresh_token_expire_days: int = 7

    # ── Agent ────────────────────────────────────────────
    agent_api_key_header: str = "X-Agent-Key"

    # ── Rate limiting ────────────────────────────────────
    rate_limit_events_per_minute: int = 1000
    rate_limit_api_per_minute: int = 120

    # ── Detection ────────────────────────────────────────
    detection_worker_count: int = 1  # Keep at 1 for your laptop
    incident_grouping_window_minutes: int = 5
    brute_force_threshold: int = 5
    brute_force_window_seconds: int = 120

    # ── Correlation engine (Phase 4) ─────────────────────
    # How far back the correlation worker looks for incidents
    # when it ticks. Chains are detected within this window.
    correlation_window_minutes: int = 60
    # How often the correlation worker scans for new chains.
    # Each tick: SELECT distinct agents with recent incidents,
    # run all correlation rules, emit chains via chain_manager.
    correlation_worker_interval_seconds: int = 30
    # Chain dedup TTL — Redis key prevents the same correlation
    # rule from re-firing for the same agent within this window.
    # Equal to correlation_window_minutes by default.
    correlation_dedup_window_minutes: int = 60

    # ── Phase 6 — hardening / lifecycle ──────────────────
    # Per-agent ingestion rate limit. A single misbehaving endpoint
    # cannot exceed this many events per minute (counted via Redis
    # INCR; over-quota batches return 429).
    per_agent_events_per_minute_limit: int = 600

    # Failed-login lockout. Once an IP exceeds this many failed
    # /api/v1/auth/login attempts inside the window, further attempts
    # from that IP are rejected for the remainder of the window.
    login_max_failures: int = 5
    login_lockout_window_seconds: int = 900   # 15 minutes

    # Data retention. Background sweeper runs hourly. Incidents and
    # attack chains are NEVER auto-deleted — they are the analytical
    # product. Events, audit logs and completed commands age out.
    retention_events_days: int = 30
    retention_audit_days: int = 90
    retention_completed_commands_days: int = 14
    retention_sweep_interval_seconds: int = 3600

    # ── Phase 7 — pilot ──────────────────────────────────
    # When True, NEW incidents are created with status="Tuning" instead
    # of "Open". Used during the baseline week: every fired incident is
    # treated as a candidate false positive until reviewed. The grouping
    # logic still groups onto existing Tuning incidents.
    tuning_mode_enabled: bool = False

    # ── Phase 7 — notifications ──────────────────────────
    # Daily digest email service. Sends every day at the configured UTC
    # hour, summarising Critical / High incidents from the last 24h.
    # Empty recipient list disables the digest entirely (the worker
    # still runs but exits each tick after the empty-recipient check).
    digest_enabled: bool = False
    digest_send_hour_utc: int = 7         # 07:00 UTC
    digest_recipients: str = "[]"          # JSON-encoded list of emails
    digest_smtp_host: str = ""
    digest_smtp_port: int = 587
    digest_smtp_username: str = ""
    digest_smtp_password: str = ""
    digest_smtp_use_tls: bool = True
    digest_from_address: str = "fortisec@localhost"
    # Immediate Critical-alert email. Rate-limited so an attack burst
    # doesn't flood the inbox; the cap is shared across all recipients.
    critical_alert_enabled: bool = False
    critical_alert_max_per_hour: int = 10

    # ── Logging ──────────────────────────────────────────
    log_level: str = "INFO"
    log_format: str = "json"

    # ── CORS ─────────────────────────────────────────────
    # Stored as a JSON string, parsed in main.py
    cors_origins: str = '["http://localhost:5173"]'

    model_config = {
        "env_file": "../.env",          # Points to fortisec-v2/.env (one level up from backend/)
        "env_prefix": "FORTISEC_",      # All env vars start with FORTISEC_
        "extra": "ignore",              # Don't crash on unknown env vars
    }


@lru_cache()
def get_settings() -> Settings:
    """Cached singleton — settings are loaded once and reused."""
    return Settings()