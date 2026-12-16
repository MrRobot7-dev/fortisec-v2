"""Shared process-name sets and path heuristics for detection rules.

All sets are :class:`frozenset` so they cannot be mutated at runtime and
remain hash-stable across worker processes.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Process category sets
# ---------------------------------------------------------------------------

OFFICE_PARENTS: frozenset[str] = frozenset({
    "winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe",
    "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe",
})

SHELLS: frozenset[str] = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe",
})

SCRIPT_INTERPRETERS: frozenset[str] = frozenset({
    "wscript.exe", "cscript.exe", "mshta.exe",
    "powershell.exe", "pwsh.exe",
})

HIGH_RISK_LOLBINS: frozenset[str] = frozenset({
    "certutil.exe", "bitsadmin.exe", "regsvr32.exe", "rundll32.exe",
    "mshta.exe", "wmic.exe", "msbuild.exe", "installutil.exe",
    "regasm.exe", "regsvcs.exe", "cmstp.exe", "scriptrunner.exe",
})

BROWSERS: frozenset[str] = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
    "brave.exe", "opera.exe", "vivaldi.exe",
})

# Common AV/EDR processes — used by DE-04 (security tool kill) to detect
# attempts to terminate defensive tooling.
SECURITY_PROCESSES: frozenset[str] = frozenset({
    # Microsoft Defender
    "msmpeng.exe", "mssense.exe", "mpcmdrun.exe", "securityhealthservice.exe",
    # Generic AV
    "avp.exe", "avgsvc.exe", "avgui.exe", "egui.exe", "ekrn.exe",
    "mcafee.exe", "mcshield.exe", "norton.exe", "nortonsecurity.exe",
    "windefend.exe",
    # EDR vendors
    "sentinelone.exe", "sentinelagent.exe",
    "csagent.exe", "csfalconservice.exe", "csfalconcontainer.exe",
    "cyserver.exe", "cybereason.exe", "minionhost.exe",
    "elastic-agent.exe", "filebeat.exe", "winlogbeat.exe",
})

# Process-dumping utilities used in LSASS credential theft (CRED-01).
DUMP_TOOLS: frozenset[str] = frozenset({
    "procdump.exe", "procdump64.exe",
})

# Common lateral-movement tooling (LM-01).
LATERAL_TOOLS: frozenset[str] = frozenset({
    "psexec.exe", "psexec64.exe", "paexec.exe", "psexesvc.exe",
})

# Auto-elevating Windows binaries abused for UAC bypass (PRIV-01).
# These binaries should never spawn children under normal operation.
UAC_BYPASS_PARENTS: frozenset[str] = frozenset({
    "fodhelper.exe", "computerdefaults.exe", "sdclt.exe",
    "eventvwr.exe", "wsreset.exe", "slui.exe",
})

# Processes that emit many "command-like" strings within their own argument
# lists (browser crash-handler URLs, IDE IPC sockets, Docker telemetry).
# Recon and similar rules should skip these to avoid noise.
BENIGN_NOISY_PROCESSES: frozenset[str] = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
    "opera.exe", "iexplore.exe", "vivaldi.exe",
    "code.exe", "code-insiders.exe", "devenv.exe",
    "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe",
    "sublime_text.exe", "notepad++.exe",
    "slack.exe", "teams.exe", "zoom.exe", "discord.exe",
    "outlook.exe", "skype.exe",
    "docker.exe", "com.docker.backend.exe", "wsl.exe", "wslhost.exe",
})

# ---------------------------------------------------------------------------
# Path heuristics
# ---------------------------------------------------------------------------

_SUSPICIOUS_PATH_RE = re.compile(
    r"\\(?:temp|tmp|appdata\\local\\temp|appdata\\roaming|public|"
    r"programdata|users\\public|downloads|windows\\temp)\\",
    re.IGNORECASE,
)


def is_suspicious_path(s: str | None) -> bool:
    """Return True if `s` references a typical attacker-staging directory.

    Used by LOLBIN rules to boost score when a download or write happens
    into a temp/public/user-writable directory rather than a sanctioned
    install location.
    """
    if not s:
        return False
    return bool(_SUSPICIOUS_PATH_RE.search(s))
