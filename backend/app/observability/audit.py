# ══════════════════════════════════════════════════════════════
# FILE: backend/app/observability/audit.py
#
# Audit trail — records every significant action in the system.
#
# Every incident status change, agent registration, user login,
# and configuration change is recorded in the audit_logs table.
# This is non-negotiable for any security tool — you need to
# answer "who changed incident #X from Open to Resolved, and when?"
#
# Usage:
#   from app.observability.audit import record_audit
#   await record_audit(
#       db=db,
#       action="incident.status_change",
#       resource_type="incident",
#       resource_id=str(incident.id),
#       user_id=user.email,
#       details={"old_status": "Open", "new_status": "Resolved"},
#   )
# ══════════════════════════════════════════════════════════════

import structlog
from uuid import uuid4
from datetime import datetime
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.models import AuditLog

logger = structlog.get_logger()


async def record_audit(
    db: AsyncSession,
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    user_id: str | None = None,
    ip_address: str | None = None,
    details: dict | None = None,
):
    """
    Write an audit log entry.

    This is called from route handlers and services whenever
    a significant action occurs. The entry is added to the
    current database session — it commits with the same
    transaction as the action it's auditing.

    Actions to audit:
      - incident.status_change
      - incident.assigned
      - agent.registered
      - user.login
      - user.login_failed
      - command.created
      - command.completed
    """
    entry = AuditLog(
        id=uuid4(),
        timestamp=datetime.utcnow(),
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        details=details or {},
    )
    db.add(entry)
    # Don't commit here — let the caller's transaction handle it.
    # The audit log entry is part of the same atomic operation.

    logger.info(
        "audit_recorded",
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        user=user_id,
    )