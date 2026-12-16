# FortiSec v2

[![CI](https://github.com/MrRobot7-dev/fortisec-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/MrRobot7-dev/fortisec-v2/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Self-hosted Endpoint Detection and Response for Windows endpoints.** A complete EDR — agent, manager, dashboard, threat-intel, correlation engine, response actions, STIX/OpenC2 export — designed to fit on a 16 GB laptop and deploy to a real endpoint with one PowerShell installer.

---

## Highlights

- **36 behavioural rules + 6 correlation chains** across 11 MITRE ATT&CK tactics (~40 % of the Enterprise matrix)
- **Sysmon-powered telemetry** — process create, network connection, DNS query, image load, process injection, registry, file
- **Live threat-intel** — URLhaus + ThreatFox feeds, ~10 K active IOCs, 30-day retroactive hunting
- **Multi-incident correlation** — automatically links related incidents into named attack chains (Ransomware Kill Chain, Recon → Lateral, etc.)
- **Active response** — Kill Process / Quarantine File over a bidirectional HTTPS command channel, end-to-end latency ≤ 15 s
- **SIEM / SOAR interop** — STIX 2.1 + OpenC2 export of incidents, IOCs, chains, commands
- **Endpoint resilience** — captive-portal aware, Deep-Freeze-survivable, NSSM-wrapped service, watchdog auto-restart
- **Single PowerShell installer** for Windows endpoints — Sysmon + audit policy + service + hardening in ~20 s
- **149 passing tests** across detection, correlation, API, export, and security surfaces

---

## Architecture

```
┌────────────────────────┐                ┌─────────────────────────────┐
│       Endpoint         │                │        Backend (manager)    │
│                        │                │                             │
│  ┌──────────────────┐  │   HTTPS        │  ┌───────────────────────┐  │
│  │ FortiSec Agent   │──┼──outbound──────┼─►│  FastAPI ingest API   │  │
│  │   (Go binary)    │  │                │  └────────────┬──────────┘  │
│  │                  │  │                │               │             │
│  │ + Sysmon         │  │                │   ┌───────────▼───────────┐ │
│  │ + Windows EvtLog │  │                │   │  Redis Streams        │ │
│  │ + FIM            │  │                │   └───────────┬───────────┘ │
│  └──────────────────┘  │                │               │             │
│         ▲              │                │   ┌───────────▼───────────┐ │
│         │              │                │   │  Detection workers    │ │
│         │  poll cmds   │                │   │  (36 rules)           │ │
│         └──────────────┼────────────────┼─► │  Correlation engine   │ │
│                        │  Kill /        │   │  (6 chain rules)      │ │
│                        │  Quarantine    │   │  IOC matcher          │ │
│                        │                │   └───────────┬───────────┘ │
└────────────────────────┘                │               │             │
                                          │   ┌───────────▼───────────┐ │
                                          │   │  PostgreSQL 16        │ │
                                          │   │  (events + incidents) │ │
                                          │   └───────────┬───────────┘ │
                                          │               │             │
                                          │   ┌───────────▼───────────┐ │
                                          │   │  Jinja2 dashboard +   │ │
                                          │   │  REST API + STIX/     │ │
                                          │   │  OpenC2 export        │ │
                                          │   └───────────┬───────────┘ │
                                          └───────────────┼─────────────┘
                                                          │
                                                  ┌───────▼────────┐
                                                  │    Analyst     │
                                                  │   (browser)    │
                                                  └────────────────┘
```

---

## Quick start

### Backend (laptop / VPS / on-campus server)

```powershell
git clone <repo>
cd fortisec-v2
Copy-Item .env.example .env      # then set a strong FORTISEC_JWT_SECRET_KEY

# Postgres + Redis via Docker
docker compose up -d postgres redis

# FastAPI backend natively
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head

# IMPORTANT: --host 0.0.0.0 so other machines can reach it
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open `http://<backend-ip>:8000` — default admin `admin@fortisec.local` / `admin` (change immediately).

### Endpoint (Windows 10/11)

Binaries are not committed to this repo. Assemble a `fortisec-stage/` folder at the repo root with these five files:

```
fortisec-stage/
├── fortisec-agent.exe       (build: cd agent; go build -o ..\fortisec-stage\fortisec-agent.exe .\cmd\agent)
├── install-fortisec.ps1     (copy from installer/)
├── sysmon-fortisec.xml      (copy from installer/ — SwiftOnSecurity baseline, CC-BY-4.0)
├── Sysmon64.exe             (download from Microsoft Sysinternals: https://learn.microsoft.com/sysinternals/downloads/sysmon)
└── nssm.exe                 (download nssm 2.24 win64 from https://nssm.cc/download)
```

Then build the distributable zip + SHA-256 with [scripts/package-fortisec-stage.ps1](scripts/package-fortisec-stage.ps1) (writes `dist/fortisec-stage.zip` and `dist/fortisec-stage.zip.sha256`).

**Manual install** — copy `fortisec-stage/` to the endpoint, then run from an elevated PowerShell:

```powershell
cd D:\fortisec-stage
.\install-fortisec.ps1 `
    -BackendUrl http://<backend-ip>:8000 `
    -AgentBinary .\fortisec-agent.exe `
    -SysmonExe .\Sysmon64.exe `
    -SysmonConfig .\sysmon-fortisec.xml
```

**One-command bootstrap** (recommended past 2–3 endpoints) — publish `dist/fortisec-stage.zip` to a URL the endpoint can reach (GitHub release, internal HTTPS, SMB share over HTTP), then on each endpoint:

```powershell
powershell -ExecutionPolicy Bypass -File bootstrap-fortisec.ps1 `
    -BackendUrl https://edr.example.edu `
    -StageZipUrl https://edr.example.edu/downloads/fortisec-stage.zip `
    -ExpectedSha256 <sha256-from-fortisec-stage.zip.sha256>
```

`bootstrap-fortisec.ps1` downloads, checksum-verifies, extracts to `C:\ProgramData\FortiSecDeploy\`, and invokes the installer. Group Policy / Intune startup scripts can call it directly.

Within 60 s of either flow, the endpoint appears at `http://<backend-ip>:8000/agents` with status **Online**.

**Uninstall** — [installer/uninstall-fortisec.ps1](installer/uninstall-fortisec.ps1) cleanly removes the service, watchdog task, binary, and config (`-KeepData` to preserve local logs; `-RemoveSysmon` to also unload Sysmon).

### Run the demo kill-chain

> ⚠️ **Lab / test machines only.** The script runs real attacker techniques (encoded PowerShell, LOLBins, persistence, etc.) so FortiSec has something to detect. It is non-destructive and cleans up its own `fortisec_demo` artifacts, but Windows Defender will flag it. Don't run it on production or personal machines.

```powershell
# On the endpoint, elevated:
powershell -ExecutionPolicy Bypass -File .\demo\trigger_attack_chain.ps1
```

90 seconds later, the dashboard fills with ~30 incidents across all 11 MITRE tactics, including patterns Defender does not detect. See `/incidents`, `/mitre`, `/chains`.

---

## Documentation

| File | Contents |
|---|---|
| [docs/SETUP_AND_OPERATIONS.md](docs/SETUP_AND_OPERATIONS.md) | Step-by-step setup, run, pause, resume, uninstall, troubleshooting — written from procedures that actually worked across two physical laptops |
| [docs/PRODUCT_GUIDE.md](docs/PRODUCT_GUIDE.md) | Features, user-friendly + technical workflows with diagrams, limitations, deployment guides for home / college / SME environments |
| [docs/academic/PROJECT_REPORT.md](docs/academic/PROJECT_REPORT.md) | Full project report — architecture, KPIs, comparative analysis, MITRE coverage, financial viability, references |
| [docs/sysmon-setup.md](docs/sysmon-setup.md) | Sysmon installation, recommended config, channel selection |
| [docs/hardening-checklist.md](docs/hardening-checklist.md) | Phase 6 endpoint + backend hardening checklist |
| [docs/privacy-notice.md](docs/privacy-notice.md) | Template for institutional / SME deployments — what is collected, what is not, retention, opt-out |
| [docs/operator-runbook.md](docs/operator-runbook.md) | Routine operator tasks — agent deploy, suppression, backup restore, alert handling |

---

## Repository layout

```
fortisec-v2/
├── agent/                       # Go agent for Windows endpoints
│   ├── cmd/agent/main.go        # entry point
│   ├── internal/
│   │   ├── collectors/          # eventlog, fim, proctree, sysmon
│   │   ├── transport/           # HTTPS, captive-portal probe, retries
│   │   ├── buffer/              # 5000-event ring buffer
│   │   ├── commands/            # kill_process / quarantine_file
│   │   ├── system/              # machine-ID hash, host info
│   │   └── config/              # YAML config loader
│   └── configs/agent.yaml.example  # config template (cp to agent.yaml for local dev runs)
├── backend/                     # Python/FastAPI manager
│   ├── app/
│   │   ├── main.py              # FastAPI app + lifespan
│   │   ├── api/v1/              # REST endpoints
│   │   ├── auth/                # JWT + API-key auth
│   │   ├── db/                  # SQLAlchemy models
│   │   ├── detection/           # 36 rules + correlation
│   │   │   ├── rules/           # one .py per rule (auto-discovered)
│   │   │   │   └── _lib/        # shared patterns / scoring / keys
│   │   │   ├── correlation/     # 6 chain rules
│   │   │   ├── engine.py        # pipeline orchestrator
│   │   │   └── registry.py      # auto-discovery
│   │   ├── services/            # ingestion, incident manager,
│   │   │                          IOC, suppression, retention,
│   │   │                          digest, STIX export, OpenC2
│   │   ├── security/            # rate limit, startup checks
│   │   ├── observability/       # structlog, audit log
│   │   └── templates/           # Jinja2 dashboard
│   ├── alembic/versions/        # 5 migrations
│   ├── tests/                   # 149 tests
│   └── requirements.txt
├── installer/
│   ├── install-fortisec.ps1     # Windows endpoint installer (manual)
│   ├── bootstrap-fortisec.ps1   # Download-and-install wrapper (GitHub / HTTPS)
│   ├── uninstall-fortisec.ps1   # Clean removal
│   └── sysmon-fortisec.xml      # Sysmon config (SwiftOnSecurity baseline)
├── scripts/
│   ├── package-fortisec-stage.ps1   # Build dist/fortisec-stage.zip + .sha256
│   ├── package-server-source.ps1    # Build dist/fortisec-v2-server-source.zip
│   ├── backup-fortisec.sh           # Nightly pg_dump | gpg (Linux VPS)
│   └── restore-fortisec.sh          # Restore-drill companion
├── demo/trigger_attack_chain.ps1    # 10-stage kill-chain demo
├── docs/                        # SETUP / PRODUCT guides + checklists
│   └── academic/PROJECT_REPORT.md  # full project report
├── .github/workflows/ci.yml     # CI: pytest + Go build/test
├── .env.example                 # backend config template
├── docker-compose.yml           # Postgres 16 + Redis 7
├── LICENSE                      # Apache 2.0
└── README.md
```

---

## Detection coverage at a glance

| Tactic | Sample rules | Sample MITRE techniques |
|---|---|---|
| Initial Access | (implicit via correlation chains) | T1078, T1133 |
| Execution | Encoded PowerShell, cmd shell, script host, scheduled task | T1059.001/003/005/007, T1053.005 |
| Persistence | Registry Run, Startup folder, Service install, Local account, IFEO hijack | T1547.001/009, T1543.003, T1136.001, T1546.012 |
| Privilege Escalation | UAC bypass, token elevation, group membership | T1548.002, T1134, T1098 |
| Defense Evasion | LOLBins (mshta/regsvr32/rundll32), event log clear, security tool disable, **AMSI bypass** | T1218.005/010/011, T1070.001, T1562.001 |
| Credential Access | Brute force, LSASS dump, browser credentials, **Mimikatz keywords** | T1110.001, T1003.001/006, T1555.003, T1558.001/002, T1550.003 |
| Discovery | Reconnaissance burst | T1033, T1082, T1083, T1087.001, T1018, T1016, T1049, T1057 |
| Lateral Movement | RDP login, **PsExec source + target side** | T1021.001/002, T1569.002 |
| Collection | Archive utility | T1560.001 |
| Command & Control | Ingress tool transfer, **PowerShell download cradle**, **DNS↔Network correlation**, IOC match | T1071, T1071.004, T1105 |
| Impact | Shadow copy delete, mass file modification, service stop, **ransomware composite** | T1486, T1490, T1489 |

Plus 6 correlation chain rules that link these into named multi-incident attacks (Ransomware Kill Chain, Recon → Lateral, Persistence → PrivEsc, BruteForce → Success, C2 → Exfil, Full Kill Chain).

---

## Tech stack

- **Agent**: Go 1.21+, `golang.org/x/sys/windows` for Event Log, `wevtapi.dll` subscriber, NSSM service wrapper
- **Backend**: Python 3.11+, FastAPI, async SQLAlchemy 2.x, asyncpg, Pydantic v2, structlog
- **Data**: PostgreSQL 16 (JSONB events + GIN indexes), Redis 7 (streams + IOC cache + rate limit)
- **Auth**: JWT (HS256) for analysts, SHA-256 API key for agents
- **Telemetry**: Sysmon (Microsoft-Windows-Sysmon/Operational), native Windows Event Log (Security, System), in-house FIM
- **Threat intel**: URLhaus, ThreatFox
- **Export formats**: STIX 2.1, OpenC2 v1.0
- **Dashboard**: Jinja2 + Chart.js (server-rendered, JWT-aware fetch helper)
- **Tests**: pytest, pytest-asyncio, aiosqlite for fast in-memory runs

---

## Development

```powershell
# Run the test suite
cd backend
.\venv\Scripts\Activate.ps1
pytest -v

# Run tests with coverage
pytest --cov=app --cov-report=html

# Add a new detection rule:
#   1. Drop a .py file into backend/app/detection/rules/
#   2. Subclass DetectionRule, implement evaluate()
#   3. Use shared patterns from app/detection/rules/_lib/
#   4. Auto-discovered at startup
#   5. Add a test in backend/tests/test_detection/
```

---

## License & attribution

Licensed under the [Apache License 2.0](LICENSE). The bundled Sysmon configuration (`installer/sysmon-fortisec.xml`) is derived from [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (CC-BY-4.0). Sysmon and NSSM are not redistributed — download them from their official sites.

Self-hosted, source-visible, no commercial dependencies. Third-party feeds (URLhaus, ThreatFox) are free for non-commercial use under abuse.ch's terms. All Python and Go dependencies are MIT / Apache 2.0 / BSD-licensed.

For comparison context against commercial EDRs (CrowdStrike, SentinelOne, Microsoft Defender for Endpoint), open-source alternatives (Wazuh, Velociraptor, OSSEC), and academic references, see `docs/academic/PROJECT_REPORT.md` §12 + §22.

---

*FortiSec v2 — built to be readable end-to-end, deployable on a laptop, and honest about its limits.*
