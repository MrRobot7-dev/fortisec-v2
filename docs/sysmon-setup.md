# Sysmon Setup for FortiSec Agents

FortiSec agents subscribe to the `Microsoft-Windows-Sysmon/Operational`
channel whenever it is present. Installing Sysinternals Sysmon on an
endpoint unlocks nine additional event types — most importantly network
connections (Event 3), DNS queries (Event 22), image loads (Event 7), and
process-injection signals (Events 8 and 10) — without writing a kernel
driver or a custom network collector.

> Sysmon is a free Microsoft Sysinternals tool. It runs as a Windows
> service in `Local System` context and ships event records to the
> Windows Event Log. The FortiSec agent reads those records the same
> way it reads `Security` and `System` events.

---

## 1. Sysmon Event IDs FortiSec Consumes

| Event ID | Meaning                  | What it unlocks for detection                          |
|----------|--------------------------|--------------------------------------------------------|
| 1        | Process Create           | Richer telemetry than 4688: image hashes, integrity level, parent command line |
| 3        | Network Connection       | Source/dest IP + port + initiator + protocol — enables IP IOC matching on real traffic |
| 7        | Image (DLL) Loaded       | Detect malicious DLL side-loading, unsigned drivers, suspicious loads into LSASS |
| 8        | CreateRemoteThread       | Classic process-injection primitive (T1055) |
| 10       | ProcessAccess            | LSASS-read detection (T1003.001), credential dumping primitives |
| 11       | FileCreate               | Drop detection for tools that bypass `Audit Object Access` |
| 13       | Registry Value Set       | Persistence + IFEO hijack with full process attribution |
| 22       | DNS Query                | Domain IOC matching; pairs with Event 3 for full network picture |
| 23       | FileDelete               | Detect binary tampering and ransomware cleanup |

These IDs are already listed in [`agent/configs/agent.yaml`](../agent/configs/agent.yaml).

---

## 2. Installing Sysmon

### 2.1 Download

The official binary is at
<https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>.
Direct ZIP:
<https://download.sysinternals.com/files/Sysmon.zip>.

Extract `Sysmon64.exe` (or `Sysmon.exe` on 32-bit) into a writable
directory such as `C:\Tools\Sysmon\`.

### 2.2 Pick a configuration file

Sysmon will not generate useful events without a configuration. Two
well-known starting points:

* **SwiftOnSecurity baseline** — opinionated single-file config, covers
  the common kill chain.
  <https://github.com/SwiftOnSecurity/sysmon-config>
* **Olaf Hartong's `sysmon-modular`** — modular config you assemble per
  MITRE technique. Use this if you want the precise rules merged from
  individual XML fragments.
  <https://github.com/olafhartong/sysmon-modular>

For the FortiSec college pilot, start with **SwiftOnSecurity**. After
the Phase 7 tuning week, switch to a customised `sysmon-fortisec.xml`
that:

1. Includes Event IDs 1, 3, 7, 8, 10, 11, 13, 22, 23 (the ones FortiSec
   consumes).
2. Excludes browsers (`chrome.exe`, `msedge.exe`, `firefox.exe`) from
   Event 3 to suppress benign-traffic noise.
3. Includes all DNS queries except `*.in-addr.arpa` reverse lookups.
4. Excludes `MsMpEng.exe` and other AV processes from Event 7 image
   loads (they load many DLLs constantly).

### 2.3 Install as a service

Run an **Administrator** PowerShell prompt:

```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
```

Verify the service is running:

```powershell
Get-Service Sysmon64
# Status: Running
```

### 2.4 Verify events are flowing

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
```

You should see Event ID 1 (Process Create) entries within seconds.

---

## 3. Endpoint Audit Policy

In addition to Sysmon, FortiSec relies on native Windows audit events
(4688 / 4625 / 4672 / etc.). Two settings must be enabled.

### 3.1 Process Creation auditing

```cmd
auditpol /set /subcategory:"Process Creation" /success:enable
```

### 3.2 Command-line logging in 4688

Group Policy →
**Computer Configuration → Administrative Templates → System → Audit Process Creation**
→ *Include command line in process creation events* → **Enabled**.

Or via registry:

```cmd
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" ^
  /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

Without this, Event 4688's `CommandLine` field is empty and several
detection rules (encoded PowerShell, CertUtil abuse, Mimikatz) cannot
fire from native audit logs alone — Sysmon Event 1 still works.

---

## 4. Uninstalling Sysmon

```powershell
C:\Tools\Sysmon\Sysmon64.exe -u
```

The FortiSec agent will silently stop receiving Sysmon events. Native
audit-channel detection continues to work.

---

## 5. Resource Cost on Endpoints

Sysmon with the SwiftOnSecurity baseline on a modern Windows 11 laptop:

| Metric                 | Idle  | Active use |
|------------------------|-------|------------|
| Sysmon CPU             | <0.1% | ~1%        |
| Sysmon RAM             | 30 MB | 50 MB      |
| Events per hour        | 200   | 2,000      |
| EventLog disk per hour | <1 MB | ~5 MB      |

If you see >5,000 events/hour per endpoint under normal use, the config
is over-inclusive — narrow the filters before scaling to 20+ endpoints
or you will saturate the backend's ingestion path.

---

## 6. Troubleshooting

| Symptom                                       | Likely cause                                                    |
|-----------------------------------------------|-----------------------------------------------------------------|
| No Sysmon events in `/events` page            | Sysmon not installed *or* agent not restarted after install     |
| Event 1 fires but Event 3 (network) does not  | Sysmon config excludes Event 3 — check the `NetworkConnect` schema in the XML |
| Many Event 7 entries from MsMpEng.exe         | Need to exclude AV processes from image-load capture            |
| Hashes field present but no `sha256` key      | Sysmon hash type configured to MD5-only — set `<HashAlgorithms>md5,sha256,imphash</HashAlgorithms>` |
| Agent shows "subscribed" but no events arrive | Sysmon service stopped — `Start-Service Sysmon64`              |
