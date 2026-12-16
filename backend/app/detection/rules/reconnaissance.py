"""
Reconnaissance — single rule that covers a wide swath of MITRE Discovery
techniques by detecting common Windows reconnaissance commands.

This rule is intentionally broad. After initial access, attackers run
"orientation" commands (whoami, net user, systeminfo, ipconfig, netstat,
tasklist, ...) almost universally. A single command is low-confidence
(could be an admin); a *cluster* in a short window is high-confidence.

We score linearly with the number of distinct recon categories observed
within a time window per agent (Redis-backed counter).

MITRE techniques covered:
  T1057       Process Discovery        (tasklist, ps)
  T1082       System Information       (systeminfo, hostname, ver)
  T1083       File and Directory       (dir /s, tree)
  T1087.001   Local Account            (net user, net localgroup)
  T1018       Remote System            (net view, ping sweep)
  T1016       Network Configuration    (ipconfig, route print, arp -a)
  T1049       Network Connections      (netstat, net share)
  T1033       System Owner / User      (whoami, query user)

The reported MITRE technique is the *first* category detected in the event.
"""

import ntpath
import re
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext


class ReconnaissanceRule(DetectionRule):

    @property
    def name(self):
        return "Reconnaissance Activity"

    @property
    def description(self):
        return "Detects Windows discovery/recon command-line patterns"

    @property
    def event_types(self):
        return ["EventLog"]

    # Process names that produce many "command-like" substrings inside their
    # own arg lists (crash-handler URLs, IPC sockets, telemetry payloads).
    # These aren't running recon — silently skip them to avoid noise.
    _BENIGN_PROCESSES = {
        # Browsers
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
        "opera.exe", "iexplore.exe", "vivaldi.exe",
        # Editors / IDEs
        "code.exe", "code-insiders.exe", "devenv.exe",
        "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe",
        "sublime_text.exe", "notepad++.exe",
        # Chat / collaboration
        "slack.exe", "teams.exe", "zoom.exe", "discord.exe",
        "outlook.exe", "skype.exe",
        # Cloud / dev infra (often runs many subprocesses with unusual args)
        "docker.exe", "com.docker.backend.exe", "wsl.exe", "wslhost.exe",
    }

    # Each entry: (category_name, MITRE_id, regex)
    #
    # Patterns avoid 1-3 character words (ver, ps) that are too short to be
    # reliably distinguished from substrings inside long command lines.
    _CATEGORIES = [
        ("system_owner", "T1033",
         re.compile(r"\bwhoami\b|\bquser(?:\.exe)?\b|\bquery\s+user\b", re.IGNORECASE)),
        ("local_accounts", "T1087.001",
         re.compile(r"\bnet(?:1)?(?:\.exe)?\s+(user|localgroup|group)\b(?!.*/add)", re.IGNORECASE)),
        ("system_info", "T1082",
         re.compile(r"\bsysteminfo(?:\.exe)?\b|\bhostname(?:\.exe)?\b|\bwmic\s+(os|computersystem|bios)\b", re.IGNORECASE)),
        ("network_config", "T1016",
         re.compile(r"\bipconfig(?:\.exe)?\b|\broute(?:\.exe)?\s+print\b|\barp(?:\.exe)?\s+-a\b|\bgetmac(?:\.exe)?\b", re.IGNORECASE)),
        ("network_connections", "T1049",
         re.compile(r"\bnetstat(?:\.exe)?\b|\bnet(?:\.exe)?\s+share\b|\bnet(?:\.exe)?\s+session\b", re.IGNORECASE)),
        ("remote_systems", "T1018",
         re.compile(r"\bnet(?:\.exe)?\s+view\b|\bping\s+-n\s+1\b|\bnltest(?:\.exe)?\s+/dclist\b", re.IGNORECASE)),
        ("processes", "T1057",
         re.compile(r"\btasklist(?:\.exe)?\b|\bget-process\b", re.IGNORECASE)),
        ("files", "T1083",
         re.compile(r"\bdir\s+/s\b|\btree(?:\.com)?\s+/f\b|\bget-childitem\s+-recurse\b", re.IGNORECASE)),
    ]

    # Minimum score required to emit a DetectionResult.
    # Single match (score 33) does not fire alone — must either repeat
    # within the 5-minute window OR hit multiple categories in one event.
    _MIN_SCORE = 40.0

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})
        if details.get("event_id") != 4688:
            return None

        process = ntpath.basename((details.get("process_name") or "")).lower()
        if process in self._BENIGN_PROCESSES:
            return None

        cmd_line = details.get("command_line") or ""
        haystack = process + " " + cmd_line

        matched = []
        for cat_name, mitre, pattern in self._CATEGORIES:
            if pattern.search(haystack):
                matched.append((cat_name, mitre))

        if not matched:
            return None

        primary_category, primary_mitre = matched[0]

        # Increment per-agent recon counter, 5-minute sliding window
        try:
            redis = context.redis_client
            key = f"fortisec:recon:{context.agent_id}"
            cnt = await redis.incr(key)
            if cnt == 1:
                await redis.expire(key, 300)
        except Exception:
            cnt = 1

        score = 25.0 + (cnt * 8.0) + (len(matched) - 1) * 10.0

        # Suppress single-event noise. Real attackers run multiple recon
        # commands in quick succession; admins typing `whoami` once shouldn't
        # produce an incident at all.
        if score < self._MIN_SCORE:
            return None

        if score >= 70:
            severity = "High"
        else:
            severity = "Medium"

        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=min(score, 85.0),
            description=(
                f"Recon command ({primary_category}): {cmd_line[:120]} "
                f"[{cnt} recon events in last 5 min]"
            ),
            mitre_tactic="Discovery",
            mitre_technique=primary_mitre,
            metadata={
                "command_line": cmd_line,
                "categories": [c for c, _ in matched],
                "recon_count_5min": cnt,
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
