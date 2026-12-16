"""Namespaced Redis key builders used by stateful detection rules.

All FortiSec keys live under the ``fortisec:`` prefix so they can be
listed/cleared with one ``KEYS fortisec:*`` (admin operation) and so
they do not collide with the Redis Stream (``fortisec:events``) or the
IOC cache (``fortisec:iocs:*``).

Naming convention::

    fortisec:<purpose>:<agent_id>[:<sub_id>]

Centralising key construction here:

1. Prevents typo-driven cache misses — a rule that builds ``"bf:..."``
   instead of ``"fortisec:bf:..."`` silently fails to find prior state.
2. Makes it trivial to grep for every consumer of a specific key.
3. Documents the TTL window expected for each key in one place.
"""
from __future__ import annotations

PREFIX = "fortisec"


# ---------------------------------------------------------------------------
# Brute force (existing rule will adopt this in Phase 3 refactor)
# ---------------------------------------------------------------------------

def brute_force_key(agent_id: str, username: str) -> str:
    """Failed-logon counter per (agent, user).

    TTL: ``settings.brute_force_window_seconds`` (default 120s).
    """
    return f"{PREFIX}:bf:{agent_id}:{username}"


# ---------------------------------------------------------------------------
# Reconnaissance / discovery burst (DISC-02)
# ---------------------------------------------------------------------------

def discovery_burst_key(agent_id: str, username: str | None = None) -> str:
    """Recon-command counter per (agent, user).

    TTL: 120 seconds (2-minute sliding window).

    Per-user scoping prevents an admin script on a shared lab box from
    polluting a different student's session counter.
    """
    user = username or "_unknown"
    return f"{PREFIX}:disc02:{agent_id}:{user}"


# ---------------------------------------------------------------------------
# Shadow copy deletion (DE-02)
# ---------------------------------------------------------------------------

def shadow_delete_key(agent_id: str) -> str:
    """Binary flag set when vssadmin/wmic/PS shadow-copy deletion is seen.

    TTL: 300 seconds. Consumed by IMPACT-01 composite via the precursor
    set; this key itself is informational and supports rule dedup.
    """
    return f"{PREFIX}:de02:{agent_id}"


# ---------------------------------------------------------------------------
# Mass file modification (IMPACT-02)
# ---------------------------------------------------------------------------

def mass_rename_key(agent_id: str, directory_key: str) -> str:
    """Per-(agent, directory) counter incremented on each suspicious rename.

    TTL: 60 seconds. Threshold-based scoring (5 / 15 / 30 within the
    window). ``directory_key`` should be a hash or normalised form of
    the parent directory to bound key cardinality.
    """
    return f"{PREFIX}:impact02:{agent_id}:{directory_key}"


# ---------------------------------------------------------------------------
# Ransomware precursor composite (IMPACT-01)
# ---------------------------------------------------------------------------

def ransomware_precursor_key(agent_id: str) -> str:
    """Redis SET. Members are signal names added by contributing rules.

    Contributors:
        ``shadow_copy_deletion``   (DE-02)
        ``event_log_cleared``      (DE-01)
        ``security_tool_killed``   (DE-04)
        ``boot_recovery_disabled`` (IMPACT-03)
        ``mass_file_encryption``   (IMPACT-02)

    SCARD ≥ 2 triggers the composite Critical alert. TTL: 300 seconds.
    """
    return f"{PREFIX}:impact01:{agent_id}"


# ---------------------------------------------------------------------------
# Boot recovery disabled (IMPACT-03)
# ---------------------------------------------------------------------------

def boot_recovery_key(agent_id: str) -> str:
    """Binary flag set on bcdedit/wbadmin invocation. TTL: 300 seconds."""
    return f"{PREFIX}:impact03:{agent_id}"


# ---------------------------------------------------------------------------
# Security tool kill (DE-04)
# ---------------------------------------------------------------------------

def security_tool_kill_key(agent_id: str) -> str:
    """Binary flag set when AV/EDR process termination is detected.
    TTL: 300 seconds."""
    return f"{PREFIX}:de04:{agent_id}"


# ---------------------------------------------------------------------------
# Correlation engine — chain dedup (Phase 4)
# ---------------------------------------------------------------------------

def correlation_chain_key(agent_id: str, chain_rule_name: str) -> str:
    """Prevents a correlation rule from firing repeatedly within one window.

    TTL: ``settings.correlation_window_minutes`` × 60 seconds.
    """
    return f"{PREFIX}:chain:{agent_id}:{chain_rule_name}"


# ---------------------------------------------------------------------------
# DNS → Network correlation (Phase 3, Sysmon-dependent)
# ---------------------------------------------------------------------------

def dns_resolve_key(agent_id: str, ip: str) -> str:
    """Most recently resolved domain for an IP, per agent.

    TTL: 300 seconds. Looked up on Sysmon Event 3 (network connection)
    to enrich the connection with a domain when present, enabling
    domain-based IOC matching on real outbound traffic.
    """
    return f"{PREFIX}:dns:{agent_id}:{ip}"


# ---------------------------------------------------------------------------
# Per-agent ingestion rate limit (Phase 6, senior-engineer item C)
# ---------------------------------------------------------------------------

def per_agent_rate_limit_key(agent_id: str, minute_bucket: str) -> str:
    """Per-agent events-per-minute counter.

    TTL: 60 seconds. ``minute_bucket`` is typically
    ``datetime.utcnow().strftime('%Y%m%d%H%M')`` so the key rolls over
    naturally on the minute boundary.
    """
    return f"{PREFIX}:rl:{agent_id}:{minute_bucket}"


# ---------------------------------------------------------------------------
# Suppression hit counters (Phase 7, senior-engineer item E)
# ---------------------------------------------------------------------------

def suppression_hit_key(rule_name: str, match_value: str) -> str:
    """Counter for how often a suppression rule has fired.

    No TTL — analysts review hit volume when deciding whether to keep,
    tune, or remove a suppression.
    """
    return f"{PREFIX}:suppression:{rule_name}:{match_value}"
