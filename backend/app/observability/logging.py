# ══════════════════════════════════════════════════════════════
# FILE: backend/app/observability/logging.py
#
# Structured JSON logging via structlog.
#
# Why this matters for an EDR:
#   The PoC used print() and Python's basic logging — unstructured,
#   unsearchable, impossible to correlate across modules.
#
#   Structured logging means every log line is a JSON object with
#   consistent fields: timestamp, level, event, module, and any
#   extra context you add. This plugs directly into ELK, Splunk,
#   CloudWatch, or any log aggregation system.
#
# Usage anywhere in the codebase:
#   import structlog
#   logger = structlog.get_logger()
#   logger.info("event_ingested", agent_id="abc", event_type="EventLog")
#
# Output (JSON mode):
#   {"event": "event_ingested", "agent_id": "abc", "event_type": "EventLog",
#    "level": "info", "timestamp": "2026-03-29T12:00:00Z"}
# ══════════════════════════════════════════════════════════════

import logging
import sys
import structlog
from app.config import get_settings


def setup_logging():
    """
    Configure structured logging for the entire application.
    Call this ONCE at startup (in main.py lifespan).
    """
    settings = get_settings()

    # Choose renderer based on config
    if settings.log_format == "json":
        renderer = structlog.processors.JSONRenderer()
    else:
        # Human-readable colored output for development
        renderer = structlog.dev.ConsoleRenderer(colors=True)

    structlog.configure(
        processors=[
            # Add context variables bound via structlog.contextvars
            structlog.contextvars.merge_contextvars,
            # Add log level as a string field
            structlog.processors.add_log_level,
            # Add ISO timestamp
            structlog.processors.TimeStamper(fmt="iso"),
            # Format exception info
            structlog.processors.format_exc_info,
            # Final renderer (JSON or console)
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, settings.log_level.upper(), logging.INFO)
        ),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )

    # Also configure stdlib logging (used by uvicorn, sqlalchemy, etc.)
    log_level = getattr(logging, settings.log_level.upper(), logging.INFO)
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=log_level,
    )

    # Quiet down noisy loggers
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)