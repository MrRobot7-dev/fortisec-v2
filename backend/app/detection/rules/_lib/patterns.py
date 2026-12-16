"""Pre-compiled regex patterns used by detection rules.

Compiling once at module load time is materially faster than per-call
:func:`re.search` when running 30+ rules across thousands of events per
second.  Patterns are deliberately permissive on word boundaries and
case to handle variant attacker styling (e.g. ``-EncodedCommand`` vs
``-enc`` vs ``-EC``) while remaining specific enough to keep false
positives low.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# PowerShell encoded command (T1059.001 / T1027)
# ---------------------------------------------------------------------------

# Note: leading `(?:^|[\s/])` rather than `\b` because the dash is a
# non-word character, so `\b-` would only match where `-` follows a word
# character (e.g. `arg-enc`), not where the dash starts a fresh argument
# (`powershell -enc ...`). Longer alternatives come first to avoid an
# early `-e` match swallowing what was meant to be `-ec`/`-enc`.
PS_ENCODED_CMD = re.compile(
    r"(?:^|[\s/])-(?:encodedcommand|enc|ec|e)\b\s+[A-Za-z0-9+/=]{8,}",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Shadow copy deletion (T1490) — DE-02
# ---------------------------------------------------------------------------

VSS_DELETE = re.compile(
    r"\bvssadmin(?:\.exe)?\s+delete\s+shadows?\b",
    re.IGNORECASE,
)
WMIC_VSS_DELETE = re.compile(
    r"\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b",
    re.IGNORECASE,
)
PS_VSS_DELETE = re.compile(
    r"\b(?:get-wmiobject|gwmi|get-ciminstance)\b[^|]*win32_shadowcopy[^|]*"
    r"(?:\|\s*for[e]?ach[^|]*\.delete|\.delete\(\))",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Event log clear (T1070.001) — DE-01
# ---------------------------------------------------------------------------

WEVTUTIL_CLEAR = re.compile(
    r"\bwevtutil(?:\.exe)?\s+cl(?:ear-log)?\b",
    re.IGNORECASE,
)
PS_CLEAR_EVENTLOG = re.compile(
    r"\b(?:clear-eventlog|clear-winevent)\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# LSASS credential dump (T1003.001) — CRED-01
# ---------------------------------------------------------------------------

# ProcDump invocation against lsass; -ma indicates full memory dump.
LSASS_PROCDUMP = re.compile(
    r"\bprocdump(?:64)?(?:\.exe)?\b.*(?:\blsass(?:\.exe)?\b|\s-ma\b)",
    re.IGNORECASE,
)
# Living-off-the-land variant using comsvcs.dll MiniDump export.
LSASS_COMSVCS = re.compile(
    r"\bcomsvcs(?:\.dll)?\b[^|\n]*\bminidump\b|\bminidump\b[^|\n]*\blsass\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# CertUtil abuse (T1140 / T1105) — EX-01
# ---------------------------------------------------------------------------

CERTUTIL_ABUSE = re.compile(
    r"\bcertutil(?:\.exe)?\b.*\b-(?:urlcache|split|decode|decodehex|encode)\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Regsvr32 abuse / Squiblydoo (T1218.010) — EX-03
# ---------------------------------------------------------------------------

REGSVR32_REMOTE = re.compile(
    r"\bregsvr32(?:\.exe)?\b.*\b/i:\s*(?:https?://|\\\\)",
    re.IGNORECASE,
)
REGSVR32_SCROBJ = re.compile(
    r"\bregsvr32(?:\.exe)?\b.*\bscrobj\.dll\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# AMSI bypass (T1562.001) — DE-03
# ---------------------------------------------------------------------------

AMSI_UTILS = re.compile(
    r"system\.management\.automation\.amsiutils",
    re.IGNORECASE,
)
AMSI_INIT_FAILED = re.compile(
    r"amsi\s*init\s*failed|amsiinitfailed",
    re.IGNORECASE,
)
AMSI_MARSHAL_COPY = re.compile(
    r"marshal\.copy.*amsi(?:scan)?|amsi(?:scan)?.*marshal\.copy",
    re.IGNORECASE | re.DOTALL,
)
AMSI_DLL = re.compile(r"\bamsi\.dll\b", re.IGNORECASE)
AMSI_BYPASS = re.compile(
    r"\bbypass\b.{0,40}\bamsi\b|\bamsi\b.{0,40}\bbypass\b",
    re.IGNORECASE | re.DOTALL,
)

# ---------------------------------------------------------------------------
# Discovery commands (T1033 / T1082 / T1016 / T1087.001) — DISC-02
# ---------------------------------------------------------------------------

DISCOVERY_NET = re.compile(
    r"\bnet(?:1)?(?:\.exe)?\s+(?:user|localgroup|group|view|share|session|accounts)\b",
    re.IGNORECASE,
)
DISCOVERY_NLTEST = re.compile(
    r"\bnltest(?:\.exe)?\s+/(?:domain_trusts|dclist|dsgetdc|trusted_domains)\b",
    re.IGNORECASE,
)
DISCOVERY_WHOAMI = re.compile(
    r"\bwhoami(?:\.exe)?(?:\s+/(?:all|priv|groups|user))?",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# PowerShell download cradles (T1059.001) — EX-06
# ---------------------------------------------------------------------------

PS_DOWNLOAD_IEX = re.compile(
    r"\b(?:iex|invoke-expression)\b[^\n]*\b(?:iwr|invoke-webrequest|wget|curl)\b",
    re.IGNORECASE,
)
PS_DOWNLOAD_STRING = re.compile(
    r"\binvoke-expression\b[^\n]*\bdownloadstring\b",
    re.IGNORECASE,
)
PS_WEBCLIENT_DOWN = re.compile(
    r"\bnet\.webclient\b[^\n]*\bdownload(?:file|string|data)\b",
    re.IGNORECASE,
)
PS_BITS_TRANSFER = re.compile(
    r"\b(?:start-bitstransfer|bitstransfer)\b",
    re.IGNORECASE,
)
PS_REFLECTION_LOAD = re.compile(
    r"\[\s*(?:system\.)?reflection\.assembly\s*\]\s*::\s*load",
    re.IGNORECASE,
)
PS_ADD_TYPE = re.compile(
    r"\badd-type\b[^\n]*\b-assemblyname\b",
    re.IGNORECASE,
)
PS_B64_CONVERT = re.compile(
    r"\[\s*(?:system\.)?convert\s*\]\s*::\s*frombase64string",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Mimikatz keywords (T1003 family / T1558.x / T1550) — CRED-02
# ---------------------------------------------------------------------------

# Ordered list of (label, compiled_pattern). Rules iterate this list and
# emit one DetectionResult per match with the label in metadata.
MIMIKATZ_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sekurlsa::logonpasswords", re.compile(r"sekurlsa::logonpasswords", re.IGNORECASE)),
    ("sekurlsa::wdigest",        re.compile(r"sekurlsa::wdigest", re.IGNORECASE)),
    ("sekurlsa::tspkg",          re.compile(r"sekurlsa::tspkg", re.IGNORECASE)),
    ("sekurlsa::kerberos",       re.compile(r"sekurlsa::kerberos", re.IGNORECASE)),
    ("lsadump::dcsync",          re.compile(r"lsadump::dcsync", re.IGNORECASE)),
    ("lsadump::sam",             re.compile(r"lsadump::sam", re.IGNORECASE)),
    ("lsadump::secrets",         re.compile(r"lsadump::secrets", re.IGNORECASE)),
    ("kerberos::golden",         re.compile(r"kerberos::golden", re.IGNORECASE)),
    ("kerberos::silver",         re.compile(r"kerberos::silver", re.IGNORECASE)),
    ("kerberos::ptt",            re.compile(r"kerberos::ptt", re.IGNORECASE)),
    ("invoke-mimikatz",          re.compile(r"\binvoke-mimikatz\b", re.IGNORECASE)),
    ("mimikatz literal",         re.compile(r"\bmimikatz\b", re.IGNORECASE)),
]

# Mimikatz commands that warrant immediate Critical scoring regardless of
# any other modifiers — full-domain or persistent-compromise techniques.
# Maps pattern label → (mitre_technique, risk_score).
MIMIKATZ_CRITICAL_OVERRIDES: dict[str, tuple[str, float]] = {
    "lsadump::dcsync":  ("T1003.006", 95.0),
    "kerberos::golden": ("T1558.001", 95.0),
    "kerberos::silver": ("T1558.002", 95.0),
    "kerberos::ptt":    ("T1550.003", 95.0),
}
