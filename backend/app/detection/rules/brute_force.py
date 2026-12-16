# Refactored from PoC's detect_bruteforce() function.
# Key improvement: Uses Redis atomic counter instead of
# O(n) database query on every single failed logon event.
#
# PoC problem: detect_bruteforce ran COUNT(*) on the events table
# for every 4625 event. With 1000 failures/min during an attack,
# this means 1000 COUNT queries scanning the same rows — O(n²).
#
# v2 solution: Redis INCR with TTL. Each failed logon increments
# a counter keyed by agent+username. Counter auto-expires after
# the window. Lookup is O(1) per event regardless of volume.

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext

class BruteForceRule(DetectionRule):

    @property
    def name(self):
        return "Brute Force Attempt"

    @property
    def description(self):
        return "Detects multiple failed logons within a sliding time window"

    @property
    def event_types(self):
        return ["EventLog"]

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})

        if details.get("event_id") != 4625:
            return None

        username = details.get("user")
        if not username or username == "-":
            return None

        # Redis atomic counter — O(1) per event
        redis = context.redis_client
        settings = context.settings
        counter_key = f"bf:{context.agent_id}:{username}"

        count = await redis.incr(counter_key)
        if count == 1:
            # First failure — set TTL for the sliding window
            await redis.expire(counter_key, settings.brute_force_window_seconds)

        if count < settings.brute_force_threshold:
            return None  # Below threshold — not yet suspicious

        # Severity escalation based on count
        if count >= 20:
            severity, score = "Critical", 90.0
        elif count >= 10:
            severity, score = "High", 75.0
        else:
            severity, score = "Medium", 55.0

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=f"{count} failed logins for '{username}' in {settings.brute_force_window_seconds}s",
            mitre_tactic="Credential Access",
            mitre_technique="T1110.001",
            metadata={
                "username": username,
                "failed_attempts": count,
                "source_ip": details.get("source_ip"),
                "computer": details.get("computer"),
            },
        )

