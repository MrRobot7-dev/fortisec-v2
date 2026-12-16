# Refactored from PoC's detect_suspicious_parent_child().
# Expanded from 3 chain categories to 4.
# Added wmiprvse.exe (WMI lateral movement).
# v2: ancestry-aware — checks full process tree, not just immediate parent.

import ntpath
from app.detection.rules.base import DetectionRule, DetectionResult, DetectionContext

class SuspiciousParentChildRule(DetectionRule):

    @property
    def name(self):
        return "Suspicious Parent-Child Execution"

    @property
    def description(self):
        return "Detects suspicious parent-child process relationships"

    @property
    def event_types(self):
        return ["EventLog"]

    CHAINS = {
        "office": {
            "parents": {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"},
            "children": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
                         "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe"},
            "severity": "Critical",
            "score": 90.0,
            "mitre": "T1204.002",
        },
        "script_host": {
            "parents": {"mshta.exe", "wscript.exe", "cscript.exe"},
            "children": {"powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe"},
            "severity": "High",
            "score": 75.0,
            "mitre": "T1059.001",
        },
        "browser": {
            "parents": {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe"},
            "children": {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
                         "certutil.exe", "mshta.exe"},
            "severity": "Medium",
            "score": 55.0,
            "mitre": "T1204.002",
        },
        "wmiprvse": {
            "parents": {"wmiprvse.exe"},
            "children": {"powershell.exe", "pwsh.exe", "cmd.exe"},
            "severity": "High",
            "score": 70.0,
            "mitre": "T1047",
        },
    }

    def _get_ancestry_names(self, details: dict) -> list[str]:
        """Extract process names from the ancestry chain (agent-provided)."""
        ancestry = details.get("ancestry")
        if not ancestry or not isinstance(ancestry, list):
            return []
        names = []
        for entry in ancestry:
            if isinstance(entry, dict) and entry.get("name"):
                names.append(ntpath.basename(entry["name"]).lower())
        return names

    async def evaluate(self, event: dict, context: DetectionContext) -> DetectionResult | None:
        details = event.get("details", {})

        if details.get("event_id") != 4688:
            return None

        parent = ntpath.basename(
            (details.get("parent_process_name") or "")
        ).lower()
        child = ntpath.basename(
            (details.get("process_name") or "")
        ).lower()
        cmd_line = (details.get("command_line") or "").lower()

        if not parent or not child:
            return None

        # Collect all ancestor names: immediate parent + full ancestry chain
        ancestor_names = [parent] + self._get_ancestry_names(details)

        for chain_name, chain in self.CHAINS.items():
            if child not in chain["children"]:
                continue

            # Check if ANY ancestor matches a suspicious parent
            matched_ancestor = None
            for anc in ancestor_names:
                if anc in chain["parents"]:
                    matched_ancestor = anc
                    break

            if not matched_ancestor:
                continue

            score = chain["score"]

            # Indirect chain (grandparent+) is slightly less suspicious
            is_indirect = matched_ancestor != parent
            if is_indirect:
                score = max(score - 10.0, 40.0)

            # Escalate for encoded PowerShell in any chain
            if "-enc" in cmd_line or "-encodedcommand" in cmd_line:
                score = min(score + 15.0, 95.0)

            severity = "Critical" if score >= 85 else chain["severity"]

            desc = f"{matched_ancestor} spawned {child} ({chain_name} chain)"
            if is_indirect:
                desc = f"{matched_ancestor} → ... → {parent} → {child} ({chain_name} indirect chain)"

            return DetectionResult(
                rule_name=self.name,
                severity=severity,
                risk_score=score,
                description=desc,
                mitre_tactic="Execution",
                mitre_technique=chain["mitre"],
                metadata={
                    "chain_type": chain_name,
                    "indirect": is_indirect,
                    "matched_ancestor": matched_ancestor,
                    "parent_process": details.get("parent_process_name"),
                    "child_process": details.get("process_name"),
                    "command_line": details.get("command_line"),
                    "ancestry": details.get("ancestry"),
                    "user": details.get("user"),
                    "computer": details.get("computer"),
                },
            )

        return None
