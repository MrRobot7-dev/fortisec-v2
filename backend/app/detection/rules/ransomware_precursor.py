"""
Ransomware Precursor Composite — IMPACT-01

The single highest-confidence alert in the rule pack. Fires only when
**two or more** distinct ransomware-precursor behaviours have been
observed on the same agent within a 5-minute window. No single one of
those behaviours is individually proof of ransomware (an IT admin
might disable a shadow copy; a sysadmin might clear an event log; an
EDR-update script might stop a security service) — but the
**combination** has no benign explanation. By the time two of these
signals appear on one host, encryption is usually 30–60 seconds away.

Contributing signals (the contributor rules SADD their label into the
``fortisec:impact01:<agent_id>`` Redis SET on detection):

    shadow_copy_deletion    — DE-02   (vssadmin / wmic / PS)
    boot_recovery_disabled  — DE-02   (bcdedit / wbadmin)
    event_log_cleared       — DE-01   (wevtutil cl / Clear-EventLog)
    security_tool_killed    — DE-04   (taskkill / sc stop AV)
    mass_file_encryption    — IMPACT-02 (>30 FIM renames in 60s)

Composite SET TTL: 300 s (5-minute correlation window).
Composite cooldown TTL: 300 s (rule won't re-fire on the same agent
within 5 minutes once it has alerted).

T1486 — Data Encrypted for Impact (and by inference the impact-stage
        ransomware playbook as a whole)
"""
from __future__ import annotations

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.redis_keys import ransomware_precursor_key


class RansomwarePrecursorCompositeRule(DetectionRule):

    @property
    def name(self) -> str:
        return "Ransomware Precursor Composite Alert"

    @property
    def description(self) -> str:
        return (
            "Fires when 2+ distinct ransomware-precursor behaviours occur "
            "on the same agent within a 5-minute window"
        )

    @property
    def event_types(self) -> list[str]:
        # Empty list = evaluate on every event type. Cheap (one SCARD per
        # event) and necessary so this fires regardless of which contributor
        # rule was last to write into the set.
        return []

    _MIN_SIGNALS = 2
    _COOLDOWN_SECONDS = 300

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        redis = context.redis_client
        agent_id = context.agent_id

        precursor_key = ransomware_precursor_key(agent_id)
        cooldown_key = precursor_key + ":cooldown"

        try:
            count = await redis.scard(precursor_key)
            if count is None or count < self._MIN_SIGNALS:
                return None

            # Cooldown so this rule does not fire on every subsequent event
            # in the 5-minute window. Incident grouping would dedupe anyway,
            # but this avoids re-running the rule body needlessly.
            if await redis.exists(cooldown_key):
                return None
            await redis.set(cooldown_key, "1", ex=self._COOLDOWN_SECONDS)

            members = await redis.smembers(precursor_key)
        except Exception:
            return None

        signals = sorted(
            m.decode() if isinstance(m, (bytes, bytearray)) else m
            for m in (members or set())
        )

        details = event.get("details", {}) or {}

        return DetectionResult(
            rule_name=self.name,
            severity="Critical",
            risk_score=95.0,
            description=(
                f"Ransomware-precursor combination detected — "
                f"{len(signals)} signals: {', '.join(signals)}"
            ),
            mitre_tactic="Impact",
            mitre_technique="T1486",
            metadata={
                "contributing_signals": signals,
                "signal_count": len(signals),
                "computer": details.get("computer"),
                "agent_id": agent_id,
            },
        )
