"""Suppression evaluation unit tests.

We mock the AsyncSession.execute() call so the test doesn't need
PostgreSQL; only the matcher and field-extractor logic are under
test here.
"""

from __future__ import annotations

import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services import suppression


def _fake_db_returning(rows):
    """Build a mock AsyncSession whose .execute() returns the given rows
    via the scalars().all() chain that the suppression service uses."""
    scalars = MagicMock()
    scalars.all = MagicMock(return_value=list(rows))
    result = MagicMock()
    result.scalars = MagicMock(return_value=scalars)
    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    return db


def _suppression(**kw):
    defaults = dict(
        id="00000000-0000-0000-0000-000000000001",
        rule_name="brute_force_logon",
        match_field="hostname",
        match_operator="eq",
        match_value="LAB-01",
        is_active=True,
        expires_at=None,
        hit_count=0,
        last_hit_at=None,
    )
    defaults.update(kw)
    return SimpleNamespace(**defaults)


@pytest.mark.asyncio
async def test_eq_hostname_match_bumps_hit_count():
    s = _suppression(match_field="hostname", match_operator="eq", match_value="LAB-01")
    db = _fake_db_returning([s])

    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon",
        agent_id="agent-uuid",
        metadata={"hostname": "LAB-01", "username": "alice"},
    )
    assert hit is s
    assert s.hit_count == 1
    assert s.last_hit_at is not None


@pytest.mark.asyncio
async def test_eq_is_case_insensitive():
    s = _suppression(match_value="LAB-01")
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon", agent_id="x",
        metadata={"hostname": "lab-01"},
    )
    assert hit is s


@pytest.mark.asyncio
async def test_contains_command_line():
    s = _suppression(
        rule_name="discovery_burst",
        match_field="command_line",
        match_operator="contains",
        match_value="lab-startup.ps1",
    )
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="discovery_burst", agent_id="x",
        metadata={"command_line": "powershell -File C:\\scripts\\lab-startup.ps1"},
    )
    assert hit is s


@pytest.mark.asyncio
async def test_regex_username():
    s = _suppression(
        match_field="username",
        match_operator="regex",
        match_value=r"^svc_backup_\d+$",
    )
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon", agent_id="x",
        metadata={"username": "svc_backup_42"},
    )
    assert hit is s


@pytest.mark.asyncio
async def test_no_match_returns_none():
    s = _suppression(match_value="OTHER-HOST")
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon", agent_id="x",
        metadata={"hostname": "LAB-01"},
    )
    assert hit is None
    assert s.hit_count == 0


@pytest.mark.asyncio
async def test_expired_suppression_skipped():
    past = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
    s = _suppression(expires_at=past)
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon", agent_id="x",
        metadata={"hostname": "LAB-01"},
    )
    # is_suppressed re-filters by expires_at; the query itself didn't
    # exclude it, but the in-memory pass should.
    assert hit is None


@pytest.mark.asyncio
async def test_bad_regex_swallowed():
    s = _suppression(
        match_field="username",
        match_operator="regex",
        match_value=r"(unclosed",
    )
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon", agent_id="x",
        metadata={"username": "alice"},
    )
    assert hit is None


@pytest.mark.asyncio
async def test_agent_id_match():
    s = _suppression(match_field="agent_id", match_value="agent-uuid")
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="brute_force_logon", agent_id="agent-uuid",
        metadata={"hostname": "anything"},
    )
    assert hit is s


@pytest.mark.asyncio
async def test_rule_name_wildcard_via_null_applies_to_any_rule():
    s = _suppression(rule_name=None, match_field="hostname", match_value="LAB-01")
    db = _fake_db_returning([s])
    hit = await suppression.is_suppressed(
        db, rule_name="some_other_rule", agent_id="x",
        metadata={"hostname": "LAB-01"},
    )
    assert hit is s
