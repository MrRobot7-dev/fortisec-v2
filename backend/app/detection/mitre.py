# MITRE ATT&CK technique database.
# Referenced by rules and the incident detail endpoint.

MITRE_TECHNIQUES = {
    # ── Execution ────────────────────────────────────────
    "T1059.001": {
        "tactic": "Execution",
        "technique": "PowerShell",
        "name": "Command and Scripting Interpreter: PowerShell",
    },
    "T1059.003": {
        "tactic": "Execution",
        "technique": "Windows Command Shell",
        "name": "Command and Scripting Interpreter: Windows Command Shell",
    },
    "T1059.005": {
        "tactic": "Execution",
        "technique": "Visual Basic",
        "name": "Command and Scripting Interpreter: Visual Basic",
    },
    "T1059.007": {
        "tactic": "Execution",
        "technique": "JavaScript",
        "name": "Command and Scripting Interpreter: JavaScript",
    },
    "T1204.002": {
        "tactic": "Execution",
        "technique": "Malicious File",
        "name": "User Execution: Malicious File",
    },
    "T1047": {
        "tactic": "Execution",
        "technique": "WMI",
        "name": "Windows Management Instrumentation",
    },
    "T1053.005": {
        "tactic": "Execution",
        "technique": "Scheduled Task",
        "name": "Scheduled Task/Job: Scheduled Task",
    },

    # ── Persistence ──────────────────────────────────────
    "T1547.001": {
        "tactic": "Persistence",
        "technique": "Registry Run Keys",
        "name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    },
    "T1547.009": {
        "tactic": "Persistence",
        "technique": "Shortcut Modification",
        "name": "Boot or Logon Autostart Execution: Shortcut Modification",
    },
    "T1543.003": {
        "tactic": "Persistence",
        "technique": "Windows Service",
        "name": "Create or Modify System Process: Windows Service",
    },
    "T1136.001": {
        "tactic": "Persistence",
        "technique": "Local Account",
        "name": "Create Account: Local Account",
    },
    "T1546.012": {
        "tactic": "Persistence",
        "technique": "IFEO Injection",
        "name": "Event Triggered Execution: Image File Execution Options Injection",
    },

    # ── Privilege Escalation ─────────────────────────────
    "T1548.002": {
        "tactic": "Privilege Escalation",
        "technique": "UAC Bypass",
        "name": "Abuse Elevation Control Mechanism: Bypass User Account Control",
    },
    "T1098": {
        "tactic": "Privilege Escalation",
        "technique": "Account Manipulation",
        "name": "Account Manipulation",
    },

    # ── Defense Evasion ──────────────────────────────────
    "T1134": {
        "tactic": "Defense Evasion",
        "technique": "Token Manipulation",
        "name": "Access Token Manipulation",
    },
    "T1027": {
        "tactic": "Defense Evasion",
        "technique": "Obfuscated Files or Information",
        "name": "Obfuscated Files or Information",
    },
    "T1218.005": {
        "tactic": "Defense Evasion",
        "technique": "Mshta",
        "name": "System Binary Proxy Execution: Mshta",
    },
    "T1218.010": {
        "tactic": "Defense Evasion",
        "technique": "Regsvr32",
        "name": "System Binary Proxy Execution: Regsvr32",
    },
    "T1218.011": {
        "tactic": "Defense Evasion",
        "technique": "Rundll32",
        "name": "System Binary Proxy Execution: Rundll32",
    },
    "T1070.001": {
        "tactic": "Defense Evasion",
        "technique": "Clear Windows Event Logs",
        "name": "Indicator Removal: Clear Windows Event Logs",
    },
    "T1562.001": {
        "tactic": "Defense Evasion",
        "technique": "Disable or Modify Tools",
        "name": "Impair Defenses: Disable or Modify Tools",
    },

    # ── Credential Access ────────────────────────────────
    "T1110": {
        "tactic": "Credential Access",
        "technique": "Brute Force",
        "name": "Brute Force",
    },
    "T1110.001": {
        "tactic": "Credential Access",
        "technique": "Password Guessing",
        "name": "Brute Force: Password Guessing",
    },
    "T1003.001": {
        "tactic": "Credential Access",
        "technique": "LSASS Memory",
        "name": "OS Credential Dumping: LSASS Memory",
    },
    "T1555.003": {
        "tactic": "Credential Access",
        "technique": "Credentials from Web Browsers",
        "name": "Credentials from Password Stores: Credentials from Web Browsers",
    },

    # ── Discovery ────────────────────────────────────────
    "T1057": {
        "tactic": "Discovery",
        "technique": "Process Discovery",
        "name": "Process Discovery",
    },
    "T1082": {
        "tactic": "Discovery",
        "technique": "System Information Discovery",
        "name": "System Information Discovery",
    },
    "T1083": {
        "tactic": "Discovery",
        "technique": "File and Directory Discovery",
        "name": "File and Directory Discovery",
    },
    "T1087.001": {
        "tactic": "Discovery",
        "technique": "Local Account Discovery",
        "name": "Account Discovery: Local Account",
    },
    "T1018": {
        "tactic": "Discovery",
        "technique": "Remote System Discovery",
        "name": "Remote System Discovery",
    },
    "T1016": {
        "tactic": "Discovery",
        "technique": "Network Configuration Discovery",
        "name": "System Network Configuration Discovery",
    },
    "T1049": {
        "tactic": "Discovery",
        "technique": "Network Connections Discovery",
        "name": "System Network Connections Discovery",
    },
    "T1033": {
        "tactic": "Discovery",
        "technique": "System Owner/User Discovery",
        "name": "System Owner/User Discovery",
    },

    # ── Lateral Movement ─────────────────────────────────
    "T1021.001": {
        "tactic": "Lateral Movement",
        "technique": "Remote Desktop Protocol",
        "name": "Remote Services: Remote Desktop Protocol",
    },
    "T1021.002": {
        "tactic": "Lateral Movement",
        "technique": "SMB / Windows Admin Shares",
        "name": "Remote Services: SMB / Windows Admin Shares",
    },
    "T1569.002": {
        "tactic": "Lateral Movement",
        "technique": "Service Execution",
        "name": "System Services: Service Execution",
    },

    # ── Collection ───────────────────────────────────────
    "T1560.001": {
        "tactic": "Collection",
        "technique": "Archive via Utility",
        "name": "Archive Collected Data: Archive via Utility",
    },

    # ── Command and Control ──────────────────────────────
    "T1071": {
        "tactic": "Command and Control",
        "technique": "Application Layer Protocol",
        "name": "Application Layer Protocol",
    },
    "T1071.001": {
        "tactic": "Command and Control",
        "technique": "Web Protocols",
        "name": "Application Layer Protocol: Web Protocols",
    },
    "T1071.004": {
        "tactic": "Command and Control",
        "technique": "DNS",
        "name": "Application Layer Protocol: DNS",
    },
    "T1105": {
        "tactic": "Command and Control",
        "technique": "Ingress Tool Transfer",
        "name": "Ingress Tool Transfer",
    },
    "T1568": {
        "tactic": "Command and Control",
        "technique": "Dynamic Resolution",
        "name": "Dynamic Resolution",
    },
    "T1568.002": {
        "tactic": "Command and Control",
        "technique": "Domain Generation Algorithms",
        "name": "Dynamic Resolution: Domain Generation Algorithms",
    },
    "T1572": {
        "tactic": "Command and Control",
        "technique": "Protocol Tunneling",
        "name": "Protocol Tunneling",
    },
    "T1090": {
        "tactic": "Command and Control",
        "technique": "Proxy",
        "name": "Proxy",
    },
    "T1095": {
        "tactic": "Command and Control",
        "technique": "Non-Application Layer Protocol",
        "name": "Non-Application Layer Protocol",
    },

    # ── Exfiltration (network-tier; unlocked by Sysmon Event 3) ──────
    "T1041": {
        "tactic": "Exfiltration",
        "technique": "Exfiltration Over C2 Channel",
        "name": "Exfiltration Over C2 Channel",
    },
    "T1048": {
        "tactic": "Exfiltration",
        "technique": "Exfiltration Over Alternative Protocol",
        "name": "Exfiltration Over Alternative Protocol",
    },

    # ── Defense Evasion — process-injection family (Sysmon 8/10) ──────
    "T1055": {
        "tactic": "Defense Evasion",
        "technique": "Process Injection",
        "name": "Process Injection",
    },
    "T1055.001": {
        "tactic": "Defense Evasion",
        "technique": "DLL Injection",
        "name": "Process Injection: Dynamic-link Library Injection",
    },
    "T1055.012": {
        "tactic": "Defense Evasion",
        "technique": "Process Hollowing",
        "name": "Process Injection: Process Hollowing",
    },

    # ── Credential Access — process-access sub-techniques (Sysmon 10) ──
    "T1003.002": {
        "tactic": "Credential Access",
        "technique": "Security Account Manager",
        "name": "OS Credential Dumping: Security Account Manager",
    },
    "T1003.006": {
        "tactic": "Credential Access",
        "technique": "DCSync",
        "name": "OS Credential Dumping: DCSync",
    },
    "T1558.001": {
        "tactic": "Credential Access",
        "technique": "Golden Ticket",
        "name": "Steal or Forge Kerberos Tickets: Golden Ticket",
    },
    "T1558.002": {
        "tactic": "Credential Access",
        "technique": "Silver Ticket",
        "name": "Steal or Forge Kerberos Tickets: Silver Ticket",
    },
    "T1550.003": {
        "tactic": "Defense Evasion",
        "technique": "Pass the Ticket",
        "name": "Use Alternate Authentication Material: Pass the Ticket",
    },

    # ── Discovery — network scanning (unlocked by Sysmon Event 3) ──────
    "T1046": {
        "tactic": "Discovery",
        "technique": "Network Service Discovery",
        "name": "Network Service Discovery",
    },

    # ── Impact ───────────────────────────────────────────
    "T1486": {
        "tactic": "Impact",
        "technique": "Data Encrypted for Impact",
        "name": "Data Encrypted for Impact",
    },
    "T1490": {
        "tactic": "Impact",
        "technique": "Inhibit System Recovery",
        "name": "Inhibit System Recovery",
    },
    "T1489": {
        "tactic": "Impact",
        "technique": "Service Stop",
        "name": "Service Stop",
    },
}
