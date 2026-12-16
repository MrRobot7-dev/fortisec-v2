# FortiSec v2 — Setup & Operations Guide

A practical, step-by-step manual covering every action you will perform during a real two-laptop (or college-pilot) deployment, written from the procedures that actually worked end-to-end.

---

## Table of contents

1. [What you are building](#1-what-you-are-building)
2. [Prerequisites](#2-prerequisites)
3. [Backend setup — laptop 1 (admin/manager)](#3-backend-setup--laptop-1-adminmanager)
4. [Agent setup — laptop 2 (endpoint)](#4-agent-setup--laptop-2-endpoint)
5. [Verifying the end-to-end pipeline](#5-verifying-the-end-to-end-pipeline)
6. [Running the demo kill-chain](#6-running-the-demo-kill-chain)
7. [Day-to-day operations](#7-day-to-day-operations)
8. [Pausing & resuming the agent](#8-pausing--resuming-the-agent)
9. [What happens if the backend goes down](#9-what-happens-if-the-backend-goes-down)
10. [Uninstalling the agent](#10-uninstalling-the-agent)
11. [Troubleshooting playbook](#11-troubleshooting-playbook)
12. [Mapping this test to a real college / SME deployment](#12-mapping-this-test-to-a-real-college--sme-deployment)

---

## 1. What you are building

A distributed EDR with two roles:

| Role | Where it lives | Talks to |
|---|---|---|
| **Backend (manager + dashboard)** | One server (in this guide: **laptop 1**). PostgreSQL + Redis in Docker; FastAPI + uvicorn natively. | Listens for agent batches on TCP 8000, serves the analyst dashboard at `http://<backend>:8000`. |
| **Agent** | Every endpoint you want to protect (in this guide: **laptop 2**). Compiled Go binary running as a Windows service. | Outbound HTTPS/HTTP to the backend; no inbound connections required. |

The agent only initiates *outbound* connections to the backend. As long as the endpoint can reach the backend over TCP 8000 (or 443 in production), nothing else about the network matters — different subnets, NAT, Wi-Fi all work identically.

---

## 2. Prerequisites

### Laptop 1 (backend host)
- Windows 10/11, Linux, or macOS — anything that runs Docker + Python
- **Docker Desktop** (running)
- **Python 3.11+** with `pip`
- **PostgreSQL client** (optional, only for troubleshooting)
- 4 vCPU / 8 GB RAM / 20 GB free disk minimum
- A LAN IP address that laptop 2 can reach (e.g. `<backend-ip>`). Both machines on the same Wi-Fi network is the simplest setup.

### Laptop 2 (endpoint)
- **Windows 10 (build 19041+) or Windows 11**
- Local administrator rights — required once during install (to register the service and Sysmon). The agent itself runs as `LocalSystem` after install.
- ~100 MB free disk
- Network reachability to laptop 1 on TCP 8000

### Tooling shipped in the repo
- `agent/fortisec-agent.exe` — pre-built Windows agent binary (rebuild with `go build` if you changed the source)
- `installer/install-fortisec.ps1` — Windows endpoint installer
- `demo/trigger_attack_chain.ps1` — multi-stage attack simulator

---

## 3. Backend setup — laptop 1 (admin/manager)

### 3.1 Bring up PostgreSQL + Redis

```powershell
cd fortisec-v2
docker compose up -d postgres redis
docker compose ps
```

You should see both containers `Up`. The compose file binds Postgres to host port `5432` and Redis to `6379` with sensible defaults; credentials are in `docker-compose.yml`.

### 3.2 Backend Python environment

```powershell
cd fortisec-v2\backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3.3 Run migrations

```powershell
alembic upgrade head
```

This applies all 5 migrations (`0001_initial_schema` → `0005_add_suppressions`). If the DB already has tables but no `alembic_version` (e.g. a previous half-complete install), run `alembic stamp 0003` first, then `alembic upgrade head`.

### 3.4 Start the backend — bind to all interfaces

Critical for two-laptop testing: uvicorn defaults to `127.0.0.1` and is invisible to laptop 2. **Use `--host 0.0.0.0`:**

```powershell
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

The console will still print `Ready — http://localhost:8000/docs` (that's a hardcoded message), but the server is actually listening on every interface. Verify from laptop 2's command line:

```powershell
Test-NetConnection -ComputerName <backend-ip> -Port 8000
```

`TcpTestSucceeded : True` means you're good.

### 3.5 First login

Open `http://localhost:8000` on laptop 1. Default seeded admin:

| User | Password | Role |
|---|---|---|
| `admin@fortisec.local` | `admin` | admin |
| `analyst@fortisec.local` | `analyst` | analyst |
| `viewer@fortisec.local` | `viewer` | viewer |

**Change the admin password immediately** under `/users` (top-right menu).

### 3.6 Find your backend's LAN IP

```powershell
ipconfig | findstr IPv4
```

Note the address on the same subnet as laptop 2 — for example `<backend-ip>`. You'll pass this to the installer on laptop 2.

---

## 4. Agent setup — laptop 2 (endpoint)

### 4.1 Prepare the staging folder

Binaries are not committed to the repo. Create a `fortisec-stage\` folder at the repo root containing these five files:

```
fortisec-stage\
├── fortisec-agent.exe          (build: cd agent; go build -o ..\fortisec-stage\fortisec-agent.exe .\cmd\agent)
├── install-fortisec.ps1        (copy from installer/)
├── Sysmon64.exe                (download: https://learn.microsoft.com/sysinternals/downloads/sysmon)
├── sysmon-fortisec.xml         (copy from installer/ — SwiftOnSecurity baseline)
└── nssm.exe                    (NSSM 2.24 win64 from https://nssm.cc)
```

Why these five files:
- `fortisec-agent.exe` — the agent itself.
- `Sysmon64.exe` + `sysmon-fortisec.xml` — Sysmon provides the richer telemetry (network, DNS, registry, process injection) the rules consume.
- `install-fortisec.ps1` — orchestrates the install.
- `nssm.exe` — wraps the plain Go binary as a proper Windows service. **Required**: Go's `main()` doesn't speak the Windows Service Control Manager protocol, so `sc.exe create` causes a 30-second SCM timeout. NSSM handles the SCM handshake transparently.

If you rebuild the agent (`go build` in [agent/](../agent/)), copy the fresh `fortisec-agent.exe` over the staged one, then re-zip with the packaging script described below.

#### 4.1a Optional — rebuild the deployment zip

[scripts/package-fortisec-stage.ps1](../scripts/package-fortisec-stage.ps1) bundles the staging folder into a single `dist/fortisec-stage.zip` (with a sibling `.sha256`) ready for distribution over HTTP, SMB, USB, or a GitHub release:

```powershell
cd fortisec-v2
powershell -ExecutionPolicy Bypass -File .\scripts\package-fortisec-stage.ps1
```

Re-run the packaging script whenever you rebuild the agent or change the Sysmon config.

A companion [scripts/package-server-source.ps1](../scripts/package-server-source.ps1) zips the backend source (sans secrets, venvs, builds, and caches) into `dist/fortisec-v2-server-source.zip` — handy when standing up the backend on a fresh VPS without using git.

### 4.2 Copy the staging folder to laptop 2

Any method — USB stick, SMB share, OneDrive, `scp`, or `iwr` from a published URL. Land it at `D:\fortisec-stage\` (or wherever; the script uses `$PSScriptRoot`).

If you have already published `fortisec-stage.zip` to a path the endpoint can reach over HTTPS, [installer/bootstrap-fortisec.ps1](../installer/bootstrap-fortisec.ps1) wraps the download + extract + install into one command (see §4.3a).

### 4.3 Run the installer

On laptop 2, open **PowerShell as Administrator**, then:

```powershell
cd D:\fortisec-stage
.\install-fortisec.ps1 `
    -BackendUrl http://<backend-ip>:8000 `
    -AgentBinary .\fortisec-agent.exe `
    -SysmonExe .\Sysmon64.exe `
    -SysmonConfig .\sysmon-fortisec.xml
```

The installer performs, in order:
1. Pre-flight (Windows version, admin rights, backend reachability)
2. Sysmon install + config load (idempotent — re-running just updates the config)
3. Audit policy: enables Process Creation auditing + command-line inclusion (Event 4688 + cmdline)
4. Time sync (`w32tm`)
5. Deploys `fortisec-agent.exe` to `C:\Program Files\FortiSec\`
6. Writes `agent.yaml` to `C:\ProgramData\FortiSec\`
7. Creates the `FortiSecAgent` Windows service via NSSM, set to auto-start, running as `LocalSystem`
8. Hardening: auto-restart on failure, binary ACL, watchdog scheduled task (runs every 5 min, restarts the service if it stopped)
9. Starts the service

Every action is logged to `C:\ProgramData\FortiSec\install.log`. Expected duration: ~20 seconds.

#### 4.3a One-command bootstrap (when the stage zip is published)

If you've hosted `fortisec-stage.zip` somewhere the endpoint can reach (e.g. `https://edr.lab.local/downloads/fortisec-stage.zip` or a GitHub release URL), [installer/bootstrap-fortisec.ps1](../installer/bootstrap-fortisec.ps1) replaces the manual copy/extract step:

```powershell
# On the endpoint, elevated PowerShell
powershell -ExecutionPolicy Bypass -File .\bootstrap-fortisec.ps1 `
    -BackendUrl https://edr.lab.local `
    -StageZipUrl https://edr.lab.local/downloads/fortisec-stage.zip `
    -ExpectedSha256 <sha256-from-dist\fortisec-stage.zip.sha256>
```

The bootstrapper downloads to `C:\ProgramData\FortiSecDeploy\`, verifies the SHA-256 against `-ExpectedSha256`, extracts, then invokes `install-fortisec.ps1` with the right flags. `-CorporateCAPath`, `-SkipSysmon`, and `-SkipHardening` pass through to the installer.

This is the recommended endpoint flow for any deployment past 2–3 machines — fewer manual file copies, deterministic content (checksummed), and the only artefact distributed is one zip.

### 4.4 If the installer fails on a stale service

A previous attempt may have applied a hardened service SDDL that locks even `Administrators` out of `delete`/`stop`. The installer now tries to clean this up itself, but if you see *"Could not remove existing FortiSecAgent service"*, run this one-time cleanup as admin and reboot:

```powershell
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\FortiSecAgent" /f
schtasks /Delete /TN FortiSecWatchdog /F 2>$null
schtasks /Delete /TN FortiSecKill /F 2>$null
Restart-Computer -Force
```

After reboot, `Get-Service FortiSecAgent` returns nothing — re-run the installer normally.

---

## 5. Verifying the end-to-end pipeline

### 5.1 Agent log on laptop 2

```powershell
Get-Content C:\ProgramData\FortiSec\agent.log -Tail 30
```

You're looking for:

```
Registered (new): agent_id=<uuid>
API key saved to config file
Ring buffer: capacity=5000
Collectors started (process tree tracking enabled)
Agent running — press Ctrl+C to stop
Sent batch: 20 events (buffered: 0)
```

If you see `Registered (new)`, the agent has reached the backend and obtained its API key.

### 5.2 Dashboard on laptop 1

Open `http://localhost:8000/agents`. Laptop 2 should appear by hostname, status **Online**, with a recent `Last seen` timestamp. First heartbeat takes up to 60 s after `Install complete.`.

### 5.3 Manual smoke test

On laptop 2 (any shell):

```powershell
powershell -EncodedCommand U3RhcnQtU2xlZXAgMzAw
```

Within ~30 s an **Encoded PowerShell Execution** incident appears at `http://localhost:8000/incidents` on laptop 1, tagged with laptop 2's hostname.

---

## 6. Running the demo kill-chain

`demo/trigger_attack_chain.ps1` exercises ~50 rules across the kill-chain in ~90 seconds:

1. Copy `demo/trigger_attack_chain.ps1` to laptop 2 (anywhere).
2. **Important — Windows Defender will flag this script.** Add the demo folder to Defender exclusions first, or click *Remove* on each alert (the script regenerates artifacts on every run):
   ```powershell
   Add-MpPreference -ExclusionPath "C:\path\to\demo\folder"
   ```
3. From an **elevated** PowerShell on laptop 2:
   ```powershell
   cd C:\path\where\you\copied\it
   powershell -ExecutionPolicy Bypass -File .\trigger_attack_chain.ps1
   ```

What it does (10 stages):
- **1–9.** Discovery → Execution → Persistence → Priv-Esc → Defense Evasion (incl. AMSI bypass) → Credential Access (incl. Mimikatz keywords) → Lateral Movement (PsExec) → C2 (incl. PS download cradle) → Collection → Impact (incl. ransomware mass-FIM).
- **10.** *Behavioral patterns Defender misses* — recon burst, slow brute force, deeply nested process tree, discovery→persistence pivot, mass FIM writes in monitored paths. Each individual command is benign; the *clustering* fires the EDR.

After ~30 s wait, on laptop 1:
- `/incidents` — ~30+ new incidents grouped by rule
- `/mitre` — ATT&CK heat-map lights up across all 10 tactics
- `/chains` — attack chains link related incidents end-to-end

---

## 7. Day-to-day operations

### 7.1 Open the dashboard
Open `http://localhost:8000` on laptop 1. Sidebar:
- **Overview** — KPI strip + 24h timeline
- **Incidents** — filterable, triage queue
- **Events** — raw event browser (paginated)
- **Agents** — fleet view + per-agent timeline
- **ATT&CK Coverage** — heat-map
- **Chains** — multi-incident attack chains
- **Threat Intel** — IOC management + feed refresh
- **Suppressions** — false-positive allowlist

### 7.2 Investigate an incident
Click an incident row → side panel opens with three tabs:
- **Overview** — summary, MITRE techniques, risk score
- **Evidence** — every triggering event; click "Process Tree" for ancestry; per-event response buttons (Kill / Quarantine)
- **Timeline** — chronological view of the incident's events

### 7.3 Issue a response command
On an event card or in the agent detail page, click **Kill Process** or **Quarantine File**. The command goes into the `commands` table; the agent polls every 10 s, executes, and acks the result. End-to-end latency ≤ 15 s.

### 7.4 Manage threat intel
At `/iocs` click **Refresh Feeds** to pull URLhaus (URLs) + ThreatFox (malware IOCs). Adding a manual IOC triggers a *retroactive hunt* — the backend scans the last 30 days of events for matches and surfaces them as `retroactive=true` incidents.

### 7.5 Suppress a false positive
On the incident detail panel: **Suppress** → choose match field (hostname, user, process name) and operator (exact, contains, regex), set an optional expiry. Future matching events skip incident creation.

---

## 8. Pausing & resuming the agent

The agent runs as service `FortiSecAgent`, *and* a scheduled task (`FortiSecWatchdog`) auto-restarts it every 5 minutes. Stopping just the service will result in it coming back within five minutes.

All commands below require an elevated PowerShell on laptop 2.

### 8.1 Stop (temporary — watchdog will restart within 5 min)
```powershell
Stop-Service FortiSecAgent
```

### 8.2 Stop and keep it stopped
```powershell
Disable-ScheduledTask -TaskName FortiSecWatchdog | Out-Null
Stop-Service FortiSecAgent
Get-Service FortiSecAgent      # confirm: Stopped
```

### 8.3 Resume
```powershell
Enable-ScheduledTask -TaskName FortiSecWatchdog | Out-Null
Start-Service FortiSecAgent
Get-Service FortiSecAgent      # confirm: Running
Get-Content C:\ProgramData\FortiSec\agent.log -Tail 10
```

### 8.4 What you'll see on the dashboard
- Within ~2 min of stop → agent status flips to **Degraded** on `/agents`
- Within ~5 min → **Offline**
- After restart → next heartbeat (within 60 s) flips it back to **Online**, with `dropped_events: N` in the heartbeat payload if the ring buffer overflowed

---

## 9. What happens if the backend goes down

The agent is built for this — it degrades gracefully, no crashes.

| Time since backend down | Agent behavior |
|---|---|
| **0 s** | Next flush (every 10 s) gets connection-refused. Log: `Batch send failed: ... — re-buffering N events`. Events go back into the ring buffer. |
| **0 s – ~25 min** | Events keep flowing into the 5000-event ring buffer. Each flush retries; failures are fast (~1 s); no CPU burn. |
| **~5 min** | Backend's agent monitor flips this agent to **offline** on the dashboard because heartbeats stopped. |
| **~25 min** | Ring buffer fills. Oldest events drop; `Dropped()` counter increments. No memory growth, no crash. |
| **Backend returns** | Next flush succeeds. Buffered events drain at ~2 batches/s (40 events/s). Heartbeat resumes; dashboard flips back to **Online**; heartbeat payload reports `dropped_events: N` if any were lost. |

**Demoing this live:** stop uvicorn on laptop 1 (`Ctrl+C`), run some attack stages on laptop 2, watch `agent.log` show `Batch send failed`, restart uvicorn, watch the buffered events flood in within a minute.

**Important caveats:**
- Events created during the outage are kept in memory only. If the agent crashes during an outage, those buffered events are lost. The graceful final-drain only runs on `Stop-Service` / `Ctrl+C`, not on crash.
- The captive-portal probe runs *before* each flush attempt — on portal Wi-Fi the agent skips the flush entirely instead of burning retries on doomed TLS handshakes.

---

## 10. Uninstalling the agent

The repo ships an idempotent uninstaller — [installer/uninstall-fortisec.ps1](../installer/uninstall-fortisec.ps1) — which is the recommended path:

```powershell
# Elevated PowerShell on the endpoint
powershell -ExecutionPolicy Bypass -File .\uninstall-fortisec.ps1

# Switches:
#   -KeepData       Preserve C:\ProgramData\FortiSec (config, logs, quarantine)
#   -RemoveSysmon   Also unload Sysmon64 (default: keep it — it is a general
#                   Windows tool other software may rely on)
```

The script:
1. Resets the service SDDL to the default (a defensive step in case a future hardened build had locked stop/delete).
2. Stops the `FortiSecAgent` service.
3. Removes the `FortiSecWatchdog` scheduled task.
4. Deletes the service registration via `sc.exe delete`.
5. Removes `C:\Program Files\FortiSec` (resetting ACL inheritance first).
6. Removes `C:\ProgramData\FortiSec` unless `-KeepData` was passed.
7. Optionally unloads Sysmon with `-u force`.

Manual fallback (only if the script is unavailable):

```powershell
Disable-ScheduledTask -TaskName FortiSecWatchdog -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName FortiSecWatchdog -Confirm:$false -ErrorAction SilentlyContinue
Stop-Service FortiSecAgent -ErrorAction SilentlyContinue
& "C:\Program Files\FortiSec\nssm.exe" remove FortiSecAgent confirm
Remove-Item -Recurse -Force "C:\Program Files\FortiSec"
Remove-Item -Recurse -Force "C:\ProgramData\FortiSec"
```

The corresponding `agents` row on the backend remains for historical context — delete it from `/agents` if desired.

---

## 11. Troubleshooting playbook

### 11.1 Agent registered but no incidents appear

**Check on laptop 2:**
```powershell
Get-Content C:\ProgramData\FortiSec\agent.log -Tail 50
```
Look for `Sent batch: N events`. If you see `Batch send failed`, the backend is unreachable — confirm `Test-NetConnection <backend-ip> -Port 8000` succeeds.

**Check on laptop 1:**
```powershell
docker compose logs redis | Select-String "fortisec:events" -SimpleMatch
```
Events should be flowing into the Redis stream. If yes, but no incidents, check the detection worker logs in the uvicorn output for `Detection worker N processed event`.

### 11.2 Service won't start — "Cannot start service"

This usually means the previous `sc.exe`-based install left a non-NSSM service. Run the cleanup from §4.4 (registry delete + reboot), then re-run the installer.

### 11.3 Installer parser error "Missing closing }"

The installer's UTF-8 BOM was stripped when copying. PowerShell 5.1 mis-decodes the em-dash and box-drawing characters as ANSI and chokes. Re-copy the file from laptop 1 (which has the BOM), or re-save with:

```powershell
$p = "D:\fortisec-stage\install-fortisec.ps1"
$t = Get-Content -Raw -Encoding UTF8 $p
[System.IO.File]::WriteAllText($p, $t, [System.Text.UTF8Encoding]::new($true))
```

### 11.4 Dashboard shows agent as offline forever

- Heartbeat interval is 60 s. Wait ≥ 2 min after Install complete before deciding it's truly offline.
- On laptop 2, confirm the service is running: `Get-Service FortiSecAgent`
- If running but offline → check `agent.log` for connection errors. Backend URL in `C:\ProgramData\FortiSec\agent.yaml` must be reachable.

### 11.5 Defender keeps deleting the demo script

Either add the demo folder to Defender exclusions (`Add-MpPreference -ExclusionPath`) or run from a folder Defender already trusts. Re-running the script regenerates artifacts each time, so a deleted artifact does not break the next run.

### 11.6 Backend won't start — "default jwt_secret_key"

Phase 6 startup checks (`backend/app/security/startup_checks.py`) refuse to boot with the default JWT secret in non-dev mode. Set a real secret:

```powershell
$env:JWT_SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(64))"
```

For permanent setup, put it in `backend/.env` (gitignored).

---

## 12. Mapping this test to a real college / SME deployment

The two-laptop setup is a faithful miniature of the production deployment. The differences are infrastructure-shaped, not architectural.

### 12.1 What changes for college / SME

| Aspect | Two-laptop test | Production deployment |
|---|---|---|
| Backend host | Laptop 1, on Wi-Fi | Cloud VPS (Hetzner / DigitalOcean / AWS) with public DNS + Let's Encrypt cert, **or** an on-campus server with internal DNS |
| Backend URL | `http://<backend-ip>:8000` | `https://edr.<your-domain>` (TLS terminated by Nginx/Caddy) |
| Backend reachability | Same Wi-Fi subnet | Public internet (cloud) or any campus subnet that allows outbound HTTPS |
| Agent install method | Manual run on each laptop | Group Policy / Intune / SCCM push of the installer + staging folder, **or** [installer/bootstrap-fortisec.ps1](../installer/bootstrap-fortisec.ps1) pulling `fortisec-stage.zip` from the backend / a GitHub release |
| Sysmon config | SwiftOnSecurity baseline as-is | Tuned per environment — see `docs/sysmon-setup.md` |
| Backend security | Default seeded passwords | Strong JWT secret, password change forced on first login, optional 2FA, firewall restricting inbound to 443 + admin SSH from your IP |
| Backups | None | Daily `pg_dump` + off-host sync via [scripts/backup-fortisec.sh](../scripts/backup-fortisec.sh) (cron at 02:00); restore drill via [scripts/restore-fortisec.sh](../scripts/restore-fortisec.sh). `backend/app/services/retention.py` handles event/audit pruning; backups are operator-managed |

### 12.2 Endpoint requirements (same for every endpoint, anywhere)

- Windows 10/11
- One-time local admin to run the installer
- Outbound TCP to the backend's URL (port 443 in production, 8000 in this test)
- ~50 MB RAM, < 1% CPU at idle
- Sysmon installed (the installer handles this)

That's it. No special subnet, no LAN reachability between endpoints, no peer discovery — every endpoint talks only to the backend.

### 12.3 Why subnets don't matter

The agent is a pure outbound client. From the network's point of view it's the same shape as a web browser:
- Endpoint → backend: `POST /api/v1/events/ingest/batch` over HTTPS
- Backend → endpoint: zero. (Response commands ride back on the agent's *poll* — the backend has no socket to the endpoint.)

If a laptop, lab desktop, or BYOD device can reach `https://google.com`, it can reach the FortiSec backend on the same egress. Different buildings, different VLANs, off-campus, behind NAT — all work identically.

### 12.4 Recommended pilot path

1. **Test pair (this guide)** — backend on your laptop, agent on a second machine. 1–2 days.
2. **Friendly pilot** — backend on a cloud VPS or on-campus server, agents on 3–5 machines you control directly. 1 week. Tune any noisy rules; add suppressions for normal lab activity.
3. **Lab/classroom pilot** — same backend, 10–20 endpoints in one supervised lab. 2 weeks. Requires faculty / IT authorisation and a privacy notice (template in `docs/privacy-notice.md`).
4. **Departmental rollout** — same backend, 50+ endpoints across multiple labs. Operational rhythm: daily digest email (already implemented in `backend/app/services/digest.py`), weekly suppression review.

---

*For architecture deep-dive see [PROJECT_REPORT.md](academic/PROJECT_REPORT.md). For end-user / institutional context see [PRODUCT_GUIDE.md](PRODUCT_GUIDE.md).*
