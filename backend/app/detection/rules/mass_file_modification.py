"""
Mass File Modification — ransomware-encryption signal.

Watches FIM events. If the same agent shows a burst of >= THRESHOLD
file modifications within WINDOW seconds, fire a Critical incident.

This is a coarse but extremely high-confidence ransomware indicator —
normal user activity rarely produces 50+ file modifications in 60s.

T1486 — Data Encrypted for Impact
"""

import time
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.redis_keys import ransomware_precursor_key


class MassFileModificationRule(DetectionRule):

    @property
    def name(self):
        return "Mass File Modification (Ransomware Signal)"

    @property
    def description(self):
        return "Detects burst of FIM modifications indicating mass encryption"

    @property
    def event_types(self):
        return ["FIM"]

    _THRESHOLD = 50
    _WINDOW_SECONDS = 60
    _COOLDOWN_KEY_TTL = 300  # don't re-fire for 5 min

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        action = details.get("action") or ""
        if action not in ("created", "modified", "deleted"):
            return None

        try:
            redis = context.redis_client
            agent_id = context.agent_id
            now = int(time.time())

            zkey = f"fortisec:fim:burst:{agent_id}"
            cooldown_key = f"fortisec:fim:burst:cooldown:{agent_id}"

            if await redis.exists(cooldown_key):
                # Already fired recently — don't repeat
                await redis.zadd(zkey, {f"{now}:{event.get('id') or details.get('file_path')}": now})
                await redis.expire(zkey, self._WINDOW_SECONDS * 2)
                return None

            # Add this event with timestamp score
            member = f"{now}:{details.get('file_path') or ''}"
            await redis.zadd(zkey, {member: now})
            # Trim entries older than the window
            await redis.zremrangebyscore(zkey, 0, now - self._WINDOW_SECONDS)
            await redis.expire(zkey, self._WINDOW_SECONDS * 2)

            count = await redis.zcard(zkey)
            if count < self._THRESHOLD:
                return None

            # Set cooldown so we don't re-fire continuously during the burst
            await redis.set(cooldown_key, "1", ex=self._COOLDOWN_KEY_TTL)

            # Contribute to IMPACT-01 composite. Mass-encryption arriving
            # alongside shadow-copy deletion / log-clearing is the unmistakable
            # ransomware trio.
            try:
                composite_key = ransomware_precursor_key(agent_id)
                await redis.sadd(composite_key, "mass_file_encryption")
                await redis.expire(composite_key, 300)
            except Exception:
                pass

            # Sample some affected paths for the metadata
            recent_members = await redis.zrange(zkey, -10, -1)
            sample_paths = []
            for m in recent_members:
                # member format: "<ts>:<path>"
                if isinstance(m, bytes):
                    m = m.decode()
                _, _, path = m.partition(":")
                if path:
                    sample_paths.append(path)
        except Exception:
            return None

        return DetectionResult(
            rule_name=self.name,
            severity="Critical",
            risk_score=95.0,
            description=(
                f"{count} file changes in {self._WINDOW_SECONDS}s — "
                f"possible ransomware encryption."
            ),
            mitre_tactic="Impact",
            mitre_technique="T1486",
            metadata={
                "burst_count": count,
                "window_seconds": self._WINDOW_SECONDS,
                "sample_paths": sample_paths[-10:],
                "computer": details.get("computer"),
            },
        )
