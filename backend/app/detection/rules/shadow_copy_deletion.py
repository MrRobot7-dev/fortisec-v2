"""
Shadow Copy Deletion / Boot Recovery Disabled — late-stage ransomware
behaviour. Removes Windows backup snapshots and disables recovery so
victims can't roll back encryption.

Patterns split into two precursor signals for the IMPACT-01 composite:

  shadow_copy_deletion:
    vssadmin delete shadows /all /quiet
    vssadmin resize shadowstorage
    wmic shadowcopy delete
    powershell ... Win32_ShadowCopy ... Delete()

  boot_recovery_disabled:
    wbadmin delete catalog/systemstatebackup
    bcdedit ... recoveryenabled no
    bcdedit ... bootstatuspolicy ignoreallfailures

T1490 — Inhibit System Recovery
"""

import re

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.redis_keys import ransomware_precursor_key


class ShadowCopyDeletionRule(DetectionRule):

    @property
    def name(self):
        return "Shadow Copy Deletion"

    @property
    def description(self):
        return "Detects deletion of Windows shadow copies (ransomware precursor)"

    @property
    def event_types(self):
        return ["EventLog"]

    # Each entry: (compiled_pattern, precursor_signal_name)
    # The signal_name controls which slot in the IMPACT-01 composite SET
    # this rule contributes to.
    _PATTERNS = [
        (re.compile(r"\bvssadmin(?:\.exe)?[^\n]+\bdelete\b[^\n]+\bshadows\b", re.IGNORECASE),
         "shadow_copy_deletion"),
        (re.compile(r"\bvssadmin(?:\.exe)?[^\n]+\bresize\b[^\n]+\bshadowstorage\b", re.IGNORECASE),
         "shadow_copy_deletion"),
        (re.compile(r"\bwmic(?:\.exe)?[^\n]+\bshadowcopy[^\n]+\bdelete\b", re.IGNORECASE),
         "shadow_copy_deletion"),
        (re.compile(r"win32_shadowcopy[^\n]+delete", re.IGNORECASE),
         "shadow_copy_deletion"),
        (re.compile(r"\bwbadmin(?:\.exe)?[^\n]+\bdelete\b[^\n]+\b(catalog|systemstatebackup|backup)\b", re.IGNORECASE),
         "boot_recovery_disabled"),
        (re.compile(r"\bbcdedit(?:\.exe)?[^\n]+\b(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b", re.IGNORECASE),
         "boot_recovery_disabled"),
    ]

    _COMPOSITE_TTL_SECONDS = 300

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        cmd_line = details.get("command_line") or ""
        for pattern, signal in self._PATTERNS:
            if not pattern.search(cmd_line):
                continue

            # Contribute to the IMPACT-01 composite. Best-effort: swallow
            # Redis errors so a transient cache outage never suppresses
            # the underlying single-event detection.
            try:
                redis = context.redis_client
                key = ransomware_precursor_key(context.agent_id)
                await redis.sadd(key, signal)
                await redis.expire(key, self._COMPOSITE_TTL_SECONDS)
            except Exception:
                pass

            return DetectionResult(
                rule_name=self.name,
                severity="Critical",
                risk_score=95.0,
                description=f"Backup/shadow-copy deletion ({signal}): {cmd_line[:140]}",
                mitre_tactic="Impact",
                mitre_technique="T1490",
                metadata={
                    "precursor_signal": signal,
                    "command_line": cmd_line,
                    "parent_process": details.get("parent_process_name"),
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                },
            )

        return None
