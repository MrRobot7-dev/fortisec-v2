"""
LSASS Memory Dumping — CRED-01

Detects classic LSASS-memory-dump primitives. Three methods are covered:

  METHOD 1 — comsvcs.dll MiniDump (rundll32 living-off-the-land trick)
  METHOD 2 — ProcDump / SQL Dumper / Process Hacker against lsass
  METHOD 3 — FIM: any ``.dmp`` file created in a user-writable directory,
             especially when the filename references ``lsass``

The previous version of this rule also matched generic Mimikatz keywords
(``sekurlsa::``, ``lsadump::``). Those are now owned by
:class:`MimikatzKeywordsRule` (CRED-02) so the two rules no longer
double-fire on a single sighting.

T1003.001 — OS Credential Dumping: LSASS Memory
"""
from __future__ import annotations

import ntpath

from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext
from app.detection.rules._lib.patterns import LSASS_PROCDUMP, LSASS_COMSVCS
from app.detection.rules._lib.lolbins import DUMP_TOOLS, is_suspicious_path


class LSASSDumpRule(DetectionRule):

    @property
    def name(self) -> str:
        return "LSASS Memory Dump Attempt"

    @property
    def description(self) -> str:
        return "Detects LSASS-dump primitives via process telemetry or file-create"

    @property
    def event_types(self) -> list[str]:
        # Empty so this rule sees both EventLog (4688 / Sysmon 1) and FIM events.
        return []

    # File-create paths to ignore — Windows itself writes legitimate
    # crash dumps here all the time (Windows Error Reporting, WerFault).
    _BENIGN_DUMP_PATH_HINTS = (
        "werfault", "windows error reporting", "watson",
        "minidump\\crashdumps", "\\dump\\",
    )

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        evt_type = event.get("event_type")
        details = event.get("details", {})

        # --- METHOD 1 & 2: command-line patterns on process create ----------
        if evt_type == "EventLog":
            eid = details.get("event_id")
            if eid not in (4688, 1):  # 4688 native, 1 = Sysmon Process Create
                return None

            cmd_line = details.get("command_line") or ""
            process = ntpath.basename((details.get("process_name") or "")).lower()

            # comsvcs MiniDump — the preferred LOLBin
            if LSASS_COMSVCS.search(cmd_line):
                return self._dump_result(
                    method="comsvcs_minidump",
                    score=92.0,
                    description=f"comsvcs.dll MiniDump invocation: {cmd_line[:140]}",
                    details=details,
                )

            # ProcDump / SQL Dumper / similar
            if process in DUMP_TOOLS and LSASS_PROCDUMP.search(cmd_line + " " + process):
                return self._dump_result(
                    method="dump_tool_against_lsass",
                    score=88.0,
                    description=f"Dump tool targeting LSASS: {cmd_line[:140]}",
                    details=details,
                )

            return None

        # --- METHOD 3: FIM .dmp file create in user-writable path ----------
        if evt_type == "FIM":
            action = (details.get("action") or "").lower()
            if action != "created":
                return None

            path = (details.get("file_path") or "").lower()
            if not path.endswith(".dmp"):
                return None
            if not is_suspicious_path(path):
                return None
            if any(hint in path for hint in self._BENIGN_DUMP_PATH_HINTS):
                return None

            # Filename referencing "lsass" is near-certain credential theft.
            filename = ntpath.basename(path)
            score = 90.0 if "lsass" in filename else 72.0
            method = "fim_lsass_dump" if "lsass" in filename else "fim_dump_in_temp"

            return self._dump_result(
                method=method,
                score=score,
                description=f"Suspicious .dmp file created: {path}",
                details=details,
            )

        return None

    def _dump_result(self, method: str, score: float, description: str,
                     details: dict) -> DetectionResult:
        severity = "Critical" if score >= 85.0 else "High"
        return DetectionResult(
            rule_name=self.name,
            severity=severity,
            risk_score=score,
            description=description,
            mitre_tactic="Credential Access",
            mitre_technique="T1003.001",
            metadata={
                "method": method,
                "command_line": details.get("command_line"),
                "process_name": details.get("process_name"),
                "file_path": details.get("file_path"),
                "user": details.get("user"),
                "computer": details.get("computer"),
            },
        )
