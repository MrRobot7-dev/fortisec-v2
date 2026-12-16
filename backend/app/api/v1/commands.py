"""
Command channel endpoints.

Three roles, three auth paths:

  POST /agents/{id}/commands        — analyst issues command (JWT, role=admin)
  GET  /agents/{id}/commands        — analyst views command history (JWT)
  GET  /agents/poll-commands        — agent polls for pending (X-Agent-Key)
  POST /agents/commands/{id}/ack    — agent reports result   (X-Agent-Key)

The agent endpoints intentionally don't take agent_id in the URL — it's
derived from the API key auth. Prevents agents from polling each other's
queues.
"""

import datetime
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update

from app.db.database import get_db
from app.db.models import Agent, Command
from app.auth.dependencies import get_current_user, get_authenticated_agent
from app.auth.rbac import require_role
from app.observability.audit import record_audit
from app.api.schemas.commands import (
    CommandIssue, CommandAck, CommandResponse,
)

router = APIRouter(tags=["Commands"])


# ── Analyst → backend (JWT) ───────────────────────────────────

@router.post("/agents/{agent_id}/commands", response_model=CommandResponse, status_code=201)
async def issue_command(
    agent_id: str,
    body: CommandIssue,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    """
    Issue a new command targeting a specific agent.

    Analyst and admin only. The command sits in 'pending' status until the
    agent polls and acknowledges. Audit-logged on creation.
    """
    agent = (await db.execute(
        select(Agent).where(Agent.id == agent_id)
    )).scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    cmd = Command(
        id=uuid4(),
        agent_id=agent.id,
        command_type=body.command_type,
        parameters=body.parameters,
        status="pending",
        created_by=user.email,
        created_at=datetime.datetime.utcnow(),
    )
    db.add(cmd)
    await db.commit()
    await db.refresh(cmd)

    await record_audit(
        db=db,
        action="command.issue",
        resource_type="command",
        resource_id=str(cmd.id),
        user_id=user.email,
        details={
            "agent_id": str(agent.id),
            "command_type": body.command_type,
            "parameters": body.parameters,
        },
    )

    return cmd


@router.get("/agents/{agent_id}/commands", response_model=list[CommandResponse])
async def list_agent_commands(
    agent_id: str,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_role("analyst", "admin")),
):
    """List recent commands for an agent (newest first). Analyst/admin only."""
    cmds = (await db.execute(
        select(Command)
        .where(Command.agent_id == agent_id)
        .order_by(Command.created_at.desc())
        .limit(limit)
    )).scalars().all()
    return cmds


# ── Agent ↔ backend (API key) ─────────────────────────────────
# Use /commands/* prefix (not /agents/*) to avoid colliding with the
# /agents/{agent_id} dynamic route in the agents router. Static-prefix
# paths are unambiguous regardless of router registration order.

@router.get("/commands/poll", response_model=list[CommandResponse])
async def poll_commands(
    agent: Agent = Depends(get_authenticated_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Agent polls every ~10s for pending commands.

    Returns all 'pending' commands for this agent and atomically marks
    them 'sent' (so a flapping agent doesn't re-execute). The agent
    must call /commands/{id}/ack with the result.
    """
    pending = (await db.execute(
        select(Command)
        .where(Command.agent_id == agent.id, Command.status == "pending")
        .order_by(Command.created_at.asc())
    )).scalars().all()

    if not pending:
        return []

    # Mark them sent in a single update to avoid re-delivery
    ids = [c.id for c in pending]
    await db.execute(
        update(Command).where(Command.id.in_(ids)).values(status="sent")
    )
    await db.commit()

    return pending


@router.post("/commands/{command_id}/ack", response_model=CommandResponse)
async def ack_command(
    command_id: str,
    body: CommandAck,
    agent: Agent = Depends(get_authenticated_agent),
    db: AsyncSession = Depends(get_db),
):
    """
    Agent reports the outcome of a command. Must match the agent
    that received it (cross-agent acks are rejected).
    """
    cmd = (await db.execute(
        select(Command).where(Command.id == command_id)
    )).scalar_one_or_none()
    if not cmd:
        raise HTTPException(status_code=404, detail="Command not found")
    if cmd.agent_id != agent.id:
        raise HTTPException(status_code=403, detail="Command does not belong to this agent")

    cmd.status = body.status
    cmd.result = body.result or {}
    cmd.completed_at = datetime.datetime.utcnow()
    await db.commit()
    await db.refresh(cmd)

    await record_audit(
        db=db,
        action=f"command.{body.status}",
        resource_type="command",
        resource_id=str(cmd.id),
        user_id=f"agent:{agent.hostname}",
        details={"command_type": cmd.command_type, "result": body.result},
    )

    return cmd
