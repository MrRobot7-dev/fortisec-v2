"""
Tests for the six Phase-4 correlation rules.

Each rule is deterministic given a list of Incident-shaped objects and
a CorrelationContext, so tests construct in-memory ``Incident`` stubs
rather than going to the database.
"""

import datetime
import uuid
import pytest
from unittest.mock import AsyncMock

from app.detection.correlation.base import CorrelationContext
from app.detection.correlation.rules.brute_force_success import BruteForceSuccessChain
from app.detection.correlation.rules.recon_lateral import ReconLateralChain
from app.detection.correlation.rules.persistence_priv_esc import PersistencePrivEscChain
from app.detection.correlation.rules.c2_exfil import C2ExfilChain
from app.detection.correlation.rules.full_kill_chain import FullKillChainDetector
from app.detection.correlation.rules.ransomware_kill_chain import RansomwareKillChain


class FakeIncident:
    """Drop-in stand-in for an Incident ORM row — same attribute names
    used by every correlation rule. The base.evaluate signature is typed
    as Sequence[Incident] but accesses by attribute, so duck-typing is fine."""

    def __init__(
        self,
        rule_name: str,
        mitre_tactic: str | None = None,
        mitre_technique: str | None = None,
        first_seen: datetime.datetime | None = None,
        last_seen: datetime.datetime | None = None,
        event_count: int = 1,
        severity: str = "Medium",
    ):
        self.id = uuid.uuid4()
        self.rule_name = rule_name
        self.mitre_tactic = mitre_tactic
        self.mitre_technique = mitre_technique
        self.first_seen = first_seen or datetime.datetime.utcnow()
        self.last_seen = last_seen or self.first_seen
        self.event_count = event_count
        self.severity = severity


@pytest.fixture
def ctx():
    """Minimal CorrelationContext — correlation rules don't actually
    use the db/redis in their evaluate(); they read only from the
    incident sequence. Mocks satisfy the dataclass constraint."""
    return CorrelationContext(
        db_session=AsyncMock(),
        redis_client=AsyncMock(),
        agent_id="test-agent-001",
        settings=None,
    )


def _t(seconds_after_zero: int) -> datetime.datetime:
    """Time helper: t(0), t(60), t(300) ... seconds past a fixed anchor."""
    base = datetime.datetime(2026, 5, 13, 12, 0, 0)
    return base + datetime.timedelta(seconds=seconds_after_zero)


# ──────────────────────────────────────────────────────────────────
# BruteForceSuccessChain
# ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_brute_to_success_within_10min_fires(ctx):
    rule = BruteForceSuccessChain()
    incidents = [
        FakeIncident("Brute Force Attempt",
                     mitre_technique="T1110.001",
                     first_seen=_t(0), last_seen=_t(120),
                     event_count=12),
        FakeIncident("RDP Login Detected",
                     mitre_technique="T1021.001",
                     first_seen=_t(180), last_seen=_t(180)),
    ]
    result = await rule.evaluate(incidents, ctx)
    assert result is not None
    assert result.severity == "Critical"
    assert "Brute Force" in result.chain_name
    assert "Lateral Movement" in result.mitre_tactics


@pytest.mark.asyncio
async def test_brute_without_success_no_fire(ctx):
    rule = BruteForceSuccessChain()
    incidents = [
        FakeIncident("Brute Force Attempt", mitre_technique="T1110.001",
                     first_seen=_t(0)),
    ]
    assert await rule.evaluate(incidents, ctx) is None


@pytest.mark.asyncio
async def test_success_outside_window_no_fire(ctx):
    rule = BruteForceSuccessChain()
    incidents = [
        FakeIncident("Brute Force Attempt", mitre_technique="T1110.001",
                     first_seen=_t(0), last_seen=_t(60)),
        FakeIncident("RDP Login Detected", mitre_technique="T1021.001",
                     first_seen=_t(1000)),  # >10 min later
    ]
    assert await rule.evaluate(incidents, ctx) is None


# ──────────────────────────────────────────────────────────────────
# ReconLateralChain
# ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_recon_then_lateral_fires(ctx):
    rule = ReconLateralChain()
    incidents = [
        FakeIncident("Reconnaissance Activity",
                     mitre_tactic="Discovery",
                     mitre_technique="T1082",
                     first_seen=_t(0), last_seen=_t(60)),
        FakeIncident("RDP Login Detected",
                     mitre_tactic="Lateral Movement",
                     mitre_technique="T1021.001",
                     first_seen=_t(120)),
    ]
    result = await rule.evaluate(incidents, ctx)
    assert result is not None
    assert "Discovery" in result.mitre_tactics
    assert "Lateral Movement" in result.mitre_tactics


@pytest.mark.asyncio
async def test_lateral_before_recon_no_fire(ctx):
    rule = ReconLateralChain()
    incidents = [
        FakeIncident("RDP Login Detected", mitre_tactic="Lateral Movement",
                     mitre_technique="T1021.001",
                     first_seen=_t(0)),
        FakeIncident("Reconnaissance Activity", mitre_tactic="Discovery",
                     mitre_technique="T1082",
                     first_seen=_t(60)),
    ]
    assert await rule.evaluate(incidents, ctx) is None


# ──────────────────────────────────────────────────────────────────
# PersistencePrivEscChain
# ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_persistence_plus_privesc_fires_either_order(ctx):
    rule = PersistencePrivEscChain()

    pers = FakeIncident("Registry Persistence",
                        mitre_tactic="Persistence",
                        mitre_technique="T1547.001",
                        first_seen=_t(0))
    privesc = FakeIncident("UAC Bypass Attempt",
                           mitre_tactic="Privilege Escalation",
                           mitre_technique="T1548.002",
                           first_seen=_t(300))

    # Persistence then PrivEsc
    assert await rule.evaluate([pers, privesc], ctx) is not None
    # PrivEsc then Persistence — same window, should still match
    assert await rule.evaluate([privesc, pers], ctx) is not None


@pytest.mark.asyncio
async def test_persistence_without_privesc_no_fire(ctx):
    rule = PersistencePrivEscChain()
    incidents = [
        FakeIncident("Registry Persistence", mitre_tactic="Persistence",
                     mitre_technique="T1547.001", first_seen=_t(0)),
    ]
    assert await rule.evaluate(incidents, ctx) is None


# ──────────────────────────────────────────────────────────────────
# C2ExfilChain
# ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_c2_then_archive_fires(ctx):
    rule = C2ExfilChain()
    incidents = [
        FakeIncident("Ingress Tool Transfer",
                     mitre_tactic="Command and Control",
                     mitre_technique="T1105",
                     first_seen=_t(0), last_seen=_t(60)),
        FakeIncident("Archive via Utility",
                     mitre_tactic="Collection",
                     mitre_technique="T1560.001",
                     first_seen=_t(300)),
    ]
    result = await rule.evaluate(incidents, ctx)
    assert result is not None
    assert "Command and Control" in result.mitre_tactics
    assert "Collection" in result.mitre_tactics


@pytest.mark.asyncio
async def test_archive_alone_no_fire(ctx):
    rule = C2ExfilChain()
    incidents = [
        FakeIncident("Archive via Utility", mitre_technique="T1560.001",
                     first_seen=_t(0)),
    ]
    assert await rule.evaluate(incidents, ctx) is None


# ──────────────────────────────────────────────────────────────────
# FullKillChainDetector
# ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_five_tactics_fires(ctx):
    rule = FullKillChainDetector()
    incidents = [
        FakeIncident("Encoded PowerShell", mitre_tactic="Execution",
                     mitre_technique="T1059.001", first_seen=_t(0)),
        FakeIncident("Registry Persistence", mitre_tactic="Persistence",
                     mitre_technique="T1547.001", first_seen=_t(60)),
        FakeIncident("UAC Bypass", mitre_tactic="Privilege Escalation",
                     mitre_technique="T1548.002", first_seen=_t(120)),
        FakeIncident("Mimikatz", mitre_tactic="Credential Access",
                     mitre_technique="T1003.001", first_seen=_t(180)),
        FakeIncident("RDP Login", mitre_tactic="Lateral Movement",
                     mitre_technique="T1021.001", first_seen=_t(240)),
    ]
    result = await rule.evaluate(incidents, ctx)
    assert result is not None
    assert result.severity == "Critical"
    assert len(result.mitre_tactics) == 5


@pytest.mark.asyncio
async def test_four_tactics_no_fire(ctx):
    rule = FullKillChainDetector()
    incidents = [
        FakeIncident("a", mitre_tactic="Execution", first_seen=_t(0)),
        FakeIncident("b", mitre_tactic="Persistence", first_seen=_t(60)),
        FakeIncident("c", mitre_tactic="Privilege Escalation", first_seen=_t(120)),
        FakeIncident("d", mitre_tactic="Credential Access", first_seen=_t(180)),
    ]
    assert await rule.evaluate(incidents, ctx) is None


@pytest.mark.asyncio
async def test_repeated_same_tactic_doesnt_count(ctx):
    """Five Execution incidents = ONE tactic, not five — should not fire."""
    rule = FullKillChainDetector()
    incidents = [
        FakeIncident(f"rule{i}", mitre_tactic="Execution", first_seen=_t(i * 30))
        for i in range(8)
    ]
    assert await rule.evaluate(incidents, ctx) is None


# ──────────────────────────────────────────────────────────────────
# RansomwareKillChain
# ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ransomware_chain_with_preceding_brute_force(ctx):
    rule = RansomwareKillChain()
    incidents = [
        FakeIncident("Brute Force Attempt",
                     mitre_tactic="Credential Access",
                     mitre_technique="T1110.001",
                     first_seen=_t(0)),
        FakeIncident("Ransomware Precursor Composite Alert",
                     mitre_tactic="Impact",
                     mitre_technique="T1486",
                     first_seen=_t(1800)),  # 30 minutes later — within 60-min window
    ]
    result = await rule.evaluate(incidents, ctx)
    assert result is not None
    assert "Ransomware Kill Chain" in result.chain_name
    assert result.severity == "Critical"


@pytest.mark.asyncio
async def test_ransomware_composite_without_access_event_no_fire(ctx):
    """Composite alone — no chain (the composite itself already fired)."""
    rule = RansomwareKillChain()
    incidents = [
        FakeIncident("Ransomware Precursor Composite Alert",
                     mitre_tactic="Impact",
                     mitre_technique="T1486",
                     first_seen=_t(0)),
    ]
    assert await rule.evaluate(incidents, ctx) is None
