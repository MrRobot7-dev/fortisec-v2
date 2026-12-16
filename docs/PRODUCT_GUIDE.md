# FortiSec v2 — Product Guide

A non-academic, deployment-oriented companion to `PROJECT_REPORT.md`. The report explains *what FortiSec is and how it works*; this guide explains *what it does for the person running it* and *how that person sets it up where they actually live, study, or work*.

---

## Table of contents

1. [Features at a glance](#1-features-at-a-glance)
2. [User-friendly workflow (analyst's day)](#2-user-friendly-workflow-analysts-day)
3. [Technical workflow (data path)](#3-technical-workflow-data-path)
4. [Deployment scenarios](#4-deployment-scenarios)
   - 4.1 [Home / single-user lab](#41-home--single-user-lab)
   - 4.2 [College / educational institution](#42-college--educational-institution)
   - 4.3 [Small or medium enterprise (SME)](#43-small-or-medium-enterprise-sme)
5. [Capacity & sizing guide](#5-capacity--sizing-guide)
6. [Limitations & honest trade-offs](#6-limitations--honest-trade-offs)
7. [Comparison shortcuts](#7-comparison-shortcuts)

---

## 1. Features at a glance

### Detection
- **36 behavioural rules** across 11 MITRE ATT&CK tactics (Initial Access → Impact).
- **6 correlation chain rules** linking multi-incident kill-chains (Recon → Lateral, Persistence → PrivEsc, Ransomware Kill Chain, Full Kill Chain, etc.).
- **Threat-intel IOC matching** against URLhaus (URLs) + ThreatFox (malware artefacts) — ~10K active indicators after first feed refresh.
- **Sysmon-powered telemetry**: process create (richer than Event 4688), network connections, DNS queries, image loads, process-injection signals, registry sets, file deletes.
- **DNS↔Network correlation**: domain IOCs fire on real outbound traffic, not just text-search of command lines.
- **Stateful rules**: brute force (sliding window on Event 4625), reconnaissance burst (clustered recon commands), ransomware mass-FIM (≥ 50 file changes in 60 s).

### Investigation
- **Process tree** built agent-side and attached to every Event 4688 / Sysmon Event 1; correlate across grandparent levels.
- **Three-tab incident panel**: Overview · Evidence · Timeline — drill from a single click into the events that produced the alert.
- **Agent timeline**: chronological per-agent view; incident-linked events highlighted.
- **Retroactive hunt**: add an IOC → backend scans the last 30 days of events → historical matches surface as `retroactive=true` incidents.
- **MITRE ATT&CK heat-map**: visual coverage at a glance, click-through to filtered incidents.
- **Attack-chain page** (`/chains`): named multi-incident chains with click-through to the constituents.

### Response
- **Kill Process** — one click on any event card → command queued → agent polls within 10 s → `taskkill /F /PID <decoded>` on the endpoint → result acked back. End-to-end latency ≤ 15 s.
- **Quarantine File** — moves the file to `C:\ProgramData\FortiSec\Quarantine\` with mode 0600.
- **Control-channel Ping** — verifies the command channel without affecting endpoint state.
- **OpenC2 serialisation**: every command record can be exported as OpenC2 v1.0 for SOAR ingestion.

### Operations
- **Bidirectional control plane over HTTPS** — endpoint needs only outbound TCP.
- **Captive-portal probe** — agent skips flush attempts when behind a portal; events buffer in the 5000-event ring buffer; flush resumes after login.
- **Deterministic machine-ID hashing** — same agent UUID across Deep-Freeze reimages (no duplicate agents in the dashboard).
- **Daily incident digest email** — Critical/High alerts from the last 24 h emailed at 07:00; configurable recipients.
- **Suppression DB** — analyst-managed allowlist with hostname/user/process/regex matching, optional expiry, hit counters.
- **Event retention sweep** — automatic deletion of events past `retention_events_days` (default 30) and audit logs past 90 days.
- **Per-agent rate limit** — one misbehaving endpoint can't flood the backend.

### Interoperability
- **STIX 2.1 export**: incidents, attack chains, IOCs → STIX bundles for SIEM (Splunk, Elastic, Sentinel) ingestion.
- **OpenC2 export**: response commands serialise to OpenC2 LS v1.0 for SOAR consumption.
- **JSON-over-HTTP API**: every dashboard view has a REST equivalent at `/api/v1/*`.
- **PostgreSQL JSONB events**: queryable directly with SQL for ad-hoc analysis.

### Deployment
- **Single-installer Windows agent**: one PowerShell invocation per endpoint, ~20 seconds, idempotent.
- **One-command endpoint bootstrap**: `bootstrap-fortisec.ps1` downloads a SHA-256-checksummed `fortisec-stage.zip` and runs the installer — ideal for GitHub-release-driven or college-fileserver-driven distribution.
- **Pre-packaged distributables**: `scripts/package-fortisec-stage.ps1` produces `dist/fortisec-stage.zip` (endpoint bundle); `scripts/package-server-source.ps1` produces `dist/fortisec-v2-server-source.zip` (backend source, secrets-scrubbed).
- **Idempotent uninstaller**: `installer/uninstall-fortisec.ps1` cleanly tears down the service, watchdog task, binary, and config.
- **Docker-composed backend services**: `docker compose up -d postgres redis`; FastAPI runs natively with uvicorn.
- **Audit trail**: every analyst action (login, status change, command, IOC, suppression) immutably logged.
- **149 passing tests** across detection, correlation, API, export, and security surfaces.

---

## 2. User-friendly workflow (analyst's day)

### 2.1 The 30-second mental model

```
┌───────────────────────┐         ┌─────────────────────────┐
│      Endpoint(s)       │         │       Backend           │
│                        │         │  (laptop / VPS / on-    │
│  ┌──────────────────┐  │ HTTPS   │   campus server)        │
│  │ FortiSec Agent   │──┼────────►│ ┌─────────────────────┐ │
│  │   + Sysmon       │  │ outbound│ │  Ingest API         │ │
│  └──────────────────┘  │         │ │  Detection workers  │ │
│       collects:        │         │ │  Correlation engine │ │
│   - Windows events     │         │ │  IOC matcher        │ │
│   - Sysmon telemetry   │         │ │  Threat-intel feeds │ │
│   - File-integrity     │         │ └──────────┬──────────┘ │
└────────────────────────┘         │            │            │
            ▲                      │  Postgres ◄┘ Redis      │
            │                      │            │            │
            │   ◄────── Commands ──┤            │            │
            │ (kill / quarantine)  │            │            │
            │                      │      ┌─────▼─────┐      │
            └──── poll every 10s ──┤      │ Dashboard │      │
                                   │      │ (browser) │      │
                                   │      └─────┬─────┘      │
                                   └────────────┼────────────┘
                                                │
                                          ┌─────▼─────┐
                                          │  Analyst  │
                                          └───────────┘
```

The analyst's job is the rightmost box. Everything else automates the path from "weird behaviour on an endpoint" to "actionable incident in front of a human."

### 2.2 The daily cycle

```
┌──────────────────────────────┐
│  07:00  Digest email arrives │
│         (Critical/High last  │
│          24h)                │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│  Open dashboard → /incidents │
│  Sort by severity, filter by │
│  "Open" status               │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│  Click incident → side panel │
│   ▸ Overview: what fired,    │
│     when, MITRE tactic, risk │
│   ▸ Evidence: triggering     │
│     events with raw JSON +   │
│     Process Tree button      │
│   ▸ Timeline: chronological  │
│     view                     │
└──────────────┬───────────────┘
               │
        ┌──────┴──────┐
        ▼             ▼
   [False positive]  [True positive]
        │             │
        ▼             ▼
   ┌──────────┐  ┌─────────────────────┐
   │ Suppress │  │ Click Kill Process  │
   │  → /sup- │  │ on the bad PID, or  │
   │   pres-  │  │ Quarantine File on  │
   │   sions  │  │ the bad path.       │
   └──────────┘  │ Acknowledge incident│
                 │ → status: Resolved  │
                 └─────────┬───────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │ Check /chains   │
                  │ → does this fit │
                  │ a kill-chain?   │
                  │ Hunt similar    │
                  │ behaviour       │
                  │ across other    │
                  │ agents.         │
                  └─────────────────┘
```

### 2.3 Most-used pages

| Page | What it answers |
|---|---|
| `/dashboard` | "How busy was the last 24 hours? Any spikes?" |
| `/incidents` | "What needs my attention right now?" |
| `/chains` | "Are any of these incidents part of the same attack?" |
| `/agents` | "Is every endpoint reporting in?" |
| `/mitre` | "What attacker techniques do we have coverage for?" |
| `/iocs` | "Add this IOC I just got from threat-intel; also: refresh feeds." |
| `/suppressions` | "Why does this rule keep firing on a known-good process?" |

### 2.4 Adding a new IOC and retro-hunting

```
[Analyst gets IOC from external sources]
        │
        ▼
┌─────────────────────────────────┐
│  Open /iocs → +Add IOC          │
│  Type: domain                   │
│  Value: badactor.example.com    │
│  Severity: High                 │
│  Source: <where I got it>       │
└──────────────┬──────────────────┘
               │
               ▼
┌─────────────────────────────────┐
│  Backend automatically:         │
│   1. Inserts into iocs table    │
│   2. Adds to Redis cache        │
│   3. Dispatches hunt_ioc() task │
│   4. SELECTs events last 30 d   │
│      matching the value         │
│   5. Creates "Retroactive Hunt" │
│      incident per matching agent│
└──────────────┬──────────────────┘
               │
               ▼
┌─────────────────────────────────┐
│  Within ~30 s: new incidents    │
│  with red RETRO HUNT badge      │
│  appear at /incidents           │
└─────────────────────────────────┘
```

### 2.5 Investigating an attack chain

```
/chains
    │
    ▼
┌─────────────────────────────────────┐
│ "Ransomware Kill Chain"             │
│ agent: lab-pc-04                    │
│ first seen: 14:32  last: 14:51      │
│                                     │
│ Linked incidents:                   │
│  ┃                                  │
│  ▶ 14:32  Brute Force Attempt       │
│  ▶ 14:36  RDP Login Detected        │
│  ▶ 14:41  LSASS Memory Dump         │
│  ▶ 14:45  Shadow Copy Deletion      │
│  ▶ 14:47  Mass File Modification    │
│  ▶ 14:51  Event Log Cleared         │
└────────────┬────────────────────────┘
             │
             ▼  click any incident
   ┌─────────────────────────┐
   │ side panel → Evidence   │
   │ → click Process Tree    │
   │ → see ancestry          │
   │ → click red kill link   │
   │   next to bad PID       │
   └─────────────────────────┘
```

---

## 3. Technical workflow (data path)

### 3.1 Event ingestion

```
[Endpoint]                                    [Backend]

Windows Event       Sysmon                 ┌──────────────────────────┐
Log channels       channel                 │ POST /api/v1/events/     │
   │                  │                    │      ingest/batch        │
   ▼                  ▼                    │ X-Agent-Key: fsec_xxx    │
┌──────────────────────────┐               │ Content-Type: app/json   │
│ EventLog collector       │               │ Body: [event1, ...]      │
│  - EvtSubscribe          │               └──────────┬───────────────┘
│  - EvtRender (XML)       │                          │
│  - field normalisation   │                          ▼
│  - ancestry from cache   │  ── batch ──►   ┌──────────────────────────┐
└────────┬─────────────────┘  every 10s     │ get_authenticated_agent  │
         │                                  │  (SHA-256 of X-Agent-Key │
         ▼                                  │   = api_key_hash lookup) │
┌──────────────────────────┐                └──────────┬───────────────┘
│ FIM collector            │                           │
│  - polled walk           │                           ▼
│  - SHA-256 on <10MB      │                ┌──────────────────────────┐
│  - emit on diff          │                │ ingest_event_batch       │
└────────┬─────────────────┘                │  - INSERT events (txn)   │
         │                                  │  - UPDATE agents.last_hb │
         ▼                                  │  - COMMIT once           │
┌──────────────────────────┐                │  - XADD fortisec:events  │
│ Ring buffer              │                │    for each event_id     │
│  (capacity 5000)         │                └──────────┬───────────────┘
│  thread-safe             │                           │
│  drop-oldest on overflow │                           ▼
└──────────────────────────┘                ┌──────────────────────────┐
                                            │ Response: 202 Accepted   │
                                            │ within ~7 ms             │
                                            └──────────────────────────┘
```

### 3.2 Detection & correlation pipeline

```
┌─────────────────────────────────────────────────────────────────┐
│                        Redis Stream                              │
│                     fortisec:events                              │
└────────────┬────────────────────────────────────────────────────┘
             │  XREADGROUP detection-workers
             ▼
┌─────────────────────────────────────────────────────────────────┐
│ Detection worker (one of N from config)                          │
│   for each event:                                                │
│     ctx = DetectionContext(db, redis, agent_id, settings)        │
│     results = run_detection_pipeline(event, ctx)                 │
│        ├─ pre-filter rules by event_type                         │
│        ├─ each rule runs in try/except (isolation)               │
│        └─ collect DetectionResult instances                      │
│     for each result:                                             │
│        handle_detection_result(result, ...)                      │
│           ├─ open Incident? merge: bump count, severity          │
│           └─ no open? INSERT new Incident                        │
│     XACK message                                                 │
└────────────┬────────────────────────────────────────────────────┘
             │  on each new Incident
             ▼
┌─────────────────────────────────────────────────────────────────┐
│ Correlation worker (every 30 s)                                  │
│   - Query incidents from last 1 h                                │
│   - For each chain rule:                                         │
│       does the chain pattern match the agent's recent incidents? │
│       INSERT AttackChain + AttackChainIncident                   │
│       dedupe per (agent, rule, window) via Redis key             │
└────────────┬────────────────────────────────────────────────────┘
             │
             ▼
     ┌───────────────┐  ┌───────────────┐  ┌────────────────┐
     │  /incidents   │  │   /chains     │  │  /mitre        │
     │   dashboard   │  │   dashboard   │  │  heat-map      │
     └───────────────┘  └───────────────┘  └────────────────┘
```

### 3.3 Command channel (response)

```
[Analyst clicks Kill Process]
            │
            ▼
┌───────────────────────────────┐
│ POST /api/v1/agents/{id}/      │
│      commands                  │
│  body: {type: kill_process,    │
│         params: {pid: "0x1234"}│
└────────────┬──────────────────┘
             │
             ▼
┌───────────────────────────────┐
│ INSERT commands                │
│  status: pending               │
│ Audit log: command issued      │
└───────────────────────────────┘

  (...up to 10s later...)

[Agent polls]
            │
            ▼
┌───────────────────────────────┐
│ GET /api/v1/commands/poll      │
│  X-Agent-Key: fsec_xxx         │
└────────────┬──────────────────┘
             │
             ▼
┌───────────────────────────────┐
│ Backend atomically:            │
│  UPDATE commands SET status =  │
│   'sent' WHERE pending          │
│   RETURNING ...                │
└────────────┬──────────────────┘
             │
             ▼
┌───────────────────────────────┐
│ Agent dispatches to handler:   │
│   kill_process →                │
│     taskkill /F /PID <decoded> │
│   quarantine_file →             │
│     os.Rename to                │
│     ProgramData\FortiSec\       │
│      Quarantine\…              │
└────────────┬──────────────────┘
             │
             ▼
┌───────────────────────────────┐
│ POST /api/v1/commands/{id}/ack │
│  body: {result: "executed",    │
│         output: "..."}         │
└────────────┬──────────────────┘
             │
             ▼
┌───────────────────────────────┐
│ UPDATE commands status         │
│ Audit log: command executed    │
│ Dashboard shows result badge   │
└───────────────────────────────┘
```

### 3.4 Threat-intel hydration

```
        ┌─────────────────────────┐
        │  Backend startup        │
        │   - load_ioc_cache()    │
        │   - reads is_active true│
        │   - SADD into Redis     │
        │     sets per IOC type:  │
        │     fortisec:iocs:ip    │
        │     fortisec:iocs:dom   │
        │     fortisec:iocs:sha256│
        │     fortisec:iocs:url   │
        └────────────┬────────────┘
                     │
       ┌─────────────┴────────────────┐
       │                              │
       ▼                              ▼
┌───────────────┐         ┌──────────────────────┐
│ Every 6 h:    │         │ Manual "Refresh"     │
│ ioc_feeds.py  │         │ button on /iocs      │
│ - URLhaus CSV │         └──────────┬───────────┘
│ - ThreatFox   │                    │
│   JSON        │  ◄─────────────────┘
└───────┬───────┘
        │
        ▼
┌──────────────────────────┐
│ Bulk upsert into iocs    │
│ ON CONFLICT (type,value) │
│  DO UPDATE last_seen     │
└───────────┬──────────────┘
            │
            ▼
┌──────────────────────────┐
│ Incrementally update     │
│ Redis cache for each new │
│ active IOC               │
└──────────────────────────┘

        Every event ingestion:
        ─────────────────────
┌──────────────────────────┐
│ IOCMatchRule iterates    │
│ known event fields (ip,  │
│ domain, sha256, url) →   │
│ SISMEMBER on Redis set   │
│ for that type.           │
│ Hit → fire incident,     │
│ increment hit_count.     │
└──────────────────────────┘
```

---

## 4. Deployment scenarios

Three categories, in increasing complexity. Pick the one closest to your environment, then read the matching section.

| Scenario | Endpoints | Backend host | Distance from this setup to real production |
|---|---|---|---|
| Home / lab | 1–5 | Your laptop or a NUC on the same LAN | Already production-grade for this scale |
| College | 10–50 | Cloud VPS (₹400–900/month) **or** on-campus server | Add faculty sign-off + privacy notice + Group Policy push |
| SME | 20–200 | Cloud VPS or on-prem VM, with backups | Add backup automation, code signing, 2FA, optional SIEM forwarder |

### 4.1 Home / single-user lab

**Goal:** protect your own machine plus 1–4 family or roommate machines, learn EDR hands-on.

#### Setup steps

```
Step 1 — Pick the backend host
   Either:
     (a) Your daily laptop (the simplest)
     (b) A small always-on PC: Intel NUC, Raspberry Pi 5, an old desktop
   Requirement: Docker Desktop or Docker Engine, 8 GB RAM, 20 GB free.

Step 2 — Stand up the backend
   git clone <repo>
   cd fortisec-v2
   docker compose up -d postgres redis
   cd backend
   python -m venv venv && .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   alembic upgrade head
   uvicorn app.main:app --host 0.0.0.0 --port 8000

Step 3 — Note the LAN IP of the backend host
   e.g. <backend-ip>

Step 4 — On each endpoint, run installer/install-fortisec.ps1
   -BackendUrl http://<backend-ip>:8000
   (Staging folder must contain fortisec-agent.exe, Sysmon64.exe,
    sysmon-fortisec.xml, nssm.exe, install-fortisec.ps1.)

Step 5 — Open http://<backend-ip>:8000 on your laptop
   Log in as admin → change password → done.
```

#### What you skip vs production
- **TLS** — local LAN traffic; HTTPS optional. If you want it, put Caddy in front of uvicorn — Caddy will get a Let's Encrypt cert via DNS challenge against your home domain.
- **Backups** — Postgres data lives in a Docker volume; copy `pgdata/` weekly to an external drive.
- **Code signing** — Defender SmartScreen will warn the first time; click "More info → Run anyway."
- **24/7 alerts** — daily digest email to your personal Gmail is plenty.

#### Day-to-day
- Skim the dashboard once a day.
- When you install new software, check incidents 30 s later — if FortiSec flags it, decide: legitimate, suppress; suspicious, investigate.
- Refresh threat-intel feeds weekly.

### 4.2 College / educational institution

**Goal:** protect a single lab or department's Windows machines (10–50 endpoints), provide a teaching artefact for cybersecurity students.

#### Pre-deployment institutional checklist

This is the hardest part — non-technical, but blocks the deployment.

```
┌─────────────────────────────────────────────────────┐
│  1. Faculty sponsor                                  │
│     CS/IT department faculty (likely your guide).    │
│                                                      │
│  2. College IT / network team authorisation          │
│     Written approval to deploy on managed endpoints. │
│     Firewall exception for outbound HTTPS to backend.│
│                                                      │
│  3. Privacy notice                                   │
│     Use template in docs/privacy-notice.md.          │
│     Lists what is collected, what is not, retention. │
│                                                      │
│  4. Scope limitation document (1 page)               │
│     - Process names / command lines / file mods      │
│     - NO keystrokes, file contents, screenshots,     │
│       browser history, mic, camera, clipboard        │
│                                                      │
│  5. Opt-out / uninstall instructions for BYOD users  │
│                                                      │
│  6. Incident-response plan                           │
│     If a real attack is detected, escalation path:   │
│     → faculty sponsor → college IT                   │
│                                                      │
│  7. Ethics committee approval (if your college       │
│     requires IEC/IRB review)                         │
└─────────────────────────────────────────────────────┘
```

**Hard rule: deploy on managed lab/classroom machines, NOT on personal student/faculty devices.**

#### Backend deployment options

| Option | Cost | Pros | Cons |
|---|---|---|---|
| Cloud VPS (Hetzner / DigitalOcean) | ₹400–900 / month | Stable public DNS, valid TLS, accessible from any subnet, students can demo from anywhere | Recurring cost; data leaves campus |
| On-campus DMZ server | ₹0 (existing infra) | Data stays on-prem | Requires DMZ access + cooperation from IT |
| On-campus internal-only | ₹0 | No data egress | Endpoints can't report off-campus |
| Your laptop + Cloudflare Tunnel | ₹0 | No VPS needed, demo-friendly | Not for permanent use |

**Recommended for pilot: cloud VPS (Hetzner CX22 ≈ ₹400/month).** Stable hostname, valid TLS via Let's Encrypt, reachable from every subnet without IT involvement.

#### Endpoint rollout flow

```
                  ┌────────────────────────────┐
                  │   Faculty sign-off + IT    │
                  │   firewall exception       │
                  └─────────────┬──────────────┘
                                │
                                ▼
                  ┌────────────────────────────┐
                  │   Backend on cloud VPS     │
                  │     edr.<college>.in       │
                  │  Nginx + Let's Encrypt     │
                  │  Strong JWT secret in .env │
                  └─────────────┬──────────────┘
                                │
                                ▼
                  ┌────────────────────────────┐
                  │ Build deployment zip:      │
                  │  scripts\package-          │
                  │   fortisec-stage.ps1       │
                  │ → dist\fortisec-stage.zip  │
                  │   + .sha256                │
                  │                            │
                  │ Publish to:                │
                  │  - GitHub release, OR      │
                  │  - https://edr.<col>/dl/   │
                  │  - SMB share / fileserver  │
                  └─────────────┬──────────────┘
                                │
                                ▼
                  ┌────────────────────────────┐
                  │ Group Policy / Intune push │
                  │ runs bootstrap-fortisec.   │
                  │ ps1 with:                  │
                  │   -BackendUrl https://…    │
                  │   -StageZipUrl https://…   │
                  │   -ExpectedSha256 <hash>   │
                  │ → checksummed download +   │
                  │   install + hardening      │
                  │ → log → install.log        │
                  └─────────────┬──────────────┘
                                │
                                ▼
                  ┌────────────────────────────┐
                  │  Endpoints report in.      │
                  │  /agents shows status      │
                  │  Online with hostnames.    │
                  └────────────────────────────┘
```

#### Recommended pilot path

| Phase | Endpoints | Duration | Goal |
|---|---|---|---|
| 0. Tuning week | Your own 3 machines | 1 week | Run normal workflows; suppress false positives; baseline rule fire rate |
| 1. Friendly pilot | 3–5 lab machines | 1 week | Validate install on shared lab hardware |
| 2. Lab pilot | 10–20 endpoints | 2 weeks | Same lab/classroom, monitor stability |
| 3. Departmental | 50 endpoints | Open-ended | Daily digest + weekly suppression review |

#### Why subnets don't matter

The agent is an outbound HTTPS client. CS-lab subnet, library subnet, faculty Wi-Fi — all work simultaneously. Different subnets, NAT, off-campus — identical behaviour. The only constraint: the endpoint must be able to reach the backend's URL on TCP 443.

### 4.3 Small or medium enterprise (SME)

**Goal:** behavioural EDR for a real organisation (20–200 endpoints) at SMB economics, with operational hygiene approaching what a CTO / CISO would sign off on.

#### Architecture diagram

```
                              ┌─────────────────────────────────────┐
                              │                                     │
                              │      Cloud VPS or on-prem VM       │
                              │                                     │
                              │  ┌─────────────────────────────┐    │
                              │  │ Nginx (TLS terminate)       │    │
                              │  │ Let's Encrypt cert          │    │
                              │  │ HSTS, TLS 1.2+ only         │    │
                              │  └────────────┬────────────────┘    │
                              │               │                     │
                              │  ┌────────────▼────────────────┐    │
   Office subnet ─────HTTPS──►│  │ uvicorn (systemd unit)      │    │
   Lab subnet ────────HTTPS──►│  │ FastAPI app                 │    │
   Remote workers ────HTTPS──►│  │ ratelimit + JWT auth        │    │
                              │  └────────┬─────────┬──────────┘    │
                              │           │         │               │
                              │       ┌───▼───┐ ┌───▼───┐           │
                              │       │ PG 16 │ │ Redis │           │
                              │       │ JSONB │ │ 7     │           │
                              │       └───┬───┘ └───────┘           │
                              │           │                         │
                              │   ┌───────▼─────────┐               │
                              │   │ Daily pg_dump   │               │
                              │   │ → encrypted S3  │               │
                              │   │ + 2nd VPS sync  │               │
                              │   └─────────────────┘               │
                              │                                     │
                              └──────────────┬──────────────────────┘
                                             │
                                             ▼
                              ┌─────────────────────────────────────┐
                              │ External integrations               │
                              │ - SMTP (digest + critical alerts)   │
                              │ - SIEM/SOAR (STIX 2.1 export)       │
                              │ - UptimeRobot ping /health          │
                              └─────────────────────────────────────┘
```

#### Setup checklist

```
INFRASTRUCTURE
  □ Provision VPS: 4 vCPU / 8 GB RAM / 100 GB SSD
  □ ufw default deny incoming
  □ ufw allow 443/tcp (web traffic)
  □ ufw allow 22/tcp from <your-mgmt-ip>
  □ Disable root SSH; SSH-key auth only
  □ fail2ban on SSH

BACKEND
  □ docker compose up -d postgres redis
  □ Bind Postgres + Redis to 127.0.0.1 only (edit compose to remove
    host port mappings if you don't need external access)
  □ Generate strong JWT secret:
      python -c "import secrets; print(secrets.token_urlsafe(64))"
    → place in /etc/fortisec/.env (chmod 0600)
  □ alembic upgrade head
  □ systemd unit for uvicorn (auto-restart on crash)
  □ Nginx reverse proxy in front of uvicorn
  □ certbot --nginx -d edr.<your-domain>
  □ Force HTTPS via HSTS header
  □ Disable TLS 1.0/1.1

SECURITY
  □ First-run: change admin password (refused by startup checks
    if default still in place)
  □ Enable 2FA for admin account
  □ Audit-log review weekly

BACKUPS  (THIS IS NOT OPTIONAL)
  □ Daily cron:
      pg_dump fortisec | gpg -c --batch \
        --passphrase-file /root/.bk-pass \
        > /backups/fortisec-$(date +%F).sql.gpg
  □ rclone to S3-compatible storage AND a second VPS
  □ Restore drill before pilot starts (rehearse on a scratch VPS,
    document the runbook, time it)
  □ Snapshot before every migration

OBSERVABILITY
  □ UptimeRobot or Healthchecks.io ping /health every 5 min
  □ logrotate on Docker logs
  □ Optional: Prometheus scrape /metrics (Phase 17 endpoint)

ENDPOINT ROLLOUT
  □ Host staging folder on a private file server
  □ Group Policy / Intune push the installer
  □ Code-sign the agent binary (free option: self-signed +
    Group Policy push of the cert)
  □ Privacy notice published internally
  □ Incident-response plan with on-call rotation
```

#### Operating rhythm

```
DAILY
  - Open digest email at 07:00
  - Triage Critical / High incidents (~ 5 min)
  - For each: investigate → respond → suppress or resolve

WEEKLY
  - Review /suppressions: any too-broad? any still needed?
  - Refresh threat-intel feeds
  - Check /agents: any offline > 24 h?

MONTHLY
  - Audit-log review
  - Backup restore drill (scratch VPS)
  - Update rules: add new patterns observed in pilot

QUARTERLY
  - Tabletop exercise: simulate a real incident with the team
  - Re-evaluate retention windows / capacity
```

#### Integrations to consider after stabilisation

- **SIEM forwarder**: cron job exporting `/api/v1/incidents/export?format=stix` to your SIEM hourly.
- **SOAR playbooks**: OpenC2 export at `/api/v1/commands/openc2` feeds your SOAR for automated response.
- **Slack / Teams webhook**: extend `services/digest.py` to also post Critical alerts immediately (rate-limited).
- **MISP integration**: import community IOCs alongside URLhaus + ThreatFox.

---

## 5. Capacity & sizing guide

### 5.1 Backend hardware

| Endpoints | vCPU | RAM | Disk | Notes |
|---|---|---|---|---|
| 1–5 (home) | 2 | 4 GB | 20 GB | Docker on your daily laptop fits comfortably |
| 5–20 (lab) | 2 | 8 GB | 40 GB | Hetzner CX22 / DO basic ≈ ₹400/mo |
| 20–100 (SME) | 4 | 8 GB | 100 GB | Hetzner CX32 ≈ ₹900/mo |
| 100–500 | 8 | 16 GB | 250 GB | Hetzner CX42 / DO regular ≈ ₹2200/mo; consider managed Postgres |

### 5.2 Per-endpoint footprint

| Resource | Value |
|---|---|
| Agent RAM (idle) | ~ 40–50 MB |
| Agent CPU (idle) | < 1 % |
| Agent disk | ~ 10 MB binary + ~ 5 MB logs (rotated) |
| Sysmon RAM | ~ 30–50 MB |
| Sysmon CPU | 1–3 % during process bursts |
| Network egress | ~ 5–20 KB/s typical; bursts to ~ 100 KB/s |

### 5.3 Storage growth

- **Default retention**: 30 days events / 90 days audit / 14 days completed commands (Phase 17).
- **Per endpoint per day**: roughly 50–500 events/hour normal, more during active use.
- **DB size at 50 endpoints × 30 days**: ~ 30–50 GB.
- The retention sweep runs daily at 03:00 UTC — runaway growth is structural unless retention is disabled.

---

## 6. Limitations & honest trade-offs

| Limitation | What this means in practice | Mitigation |
|---|---|---|
| **No kernel-mode tamper protection** | A determined admin on the endpoint can take ownership of the service registry key and stop the agent | Watchdog + auto-restart + binary ACL handle accidental and casual attempts; document this clearly to users |
| **Windows-only agent** | Linux / macOS endpoints unsupported | Future scope; Wazuh or osquery for those endpoints in the meantime |
| **No ML detection** | All rules are deterministic patterns | Behavioural depth + correlation engine compensate for most cases; ML is genuinely future scope |
| **No commercial threat-intel** | Free feeds (URLhaus, ThreatFox) less broad than Mandiant / Recorded Future | Add MISP integration for community sharing; pay for commercial feeds if budget allows |
| **Single-tenant** | One backend per organisation | Acceptable for most SME / college deployments |
| **No paging integration (yet)** | Critical incidents at 03:00 sit until morning unless someone's watching | Daily digest covers most cases; extend `services/digest.py` for Slack/PagerDuty if needed |
| **Code signing** | Unsigned agent triggers SmartScreen warnings | Self-sign + GPO cert push for free; OV cert (₹15–25K/yr) for clean install |
| **No SOC 2 / ISO 27001 attestation** | Audit logs present but compliance evidence chain not automated | Not a blocker for non-regulated SMEs; consult an auditor for regulated ones |
| **Browser-only dashboard** | No mobile UI, no SPA | API is fully RESTful — wrap with whatever UX you need |
| **Backups operator-managed** | Retention is automatic, but full DB backups are your job | SME setup checklist above includes a working pattern |

For the canonical limitations list with the exact technical reasoning, see `PROJECT_REPORT.md` §19.

---

## 7. Comparison shortcuts

### vs Microsoft Defender (signature AV)

| Aspect | Defender | FortiSec v2 |
|---|---|---|
| Detection model | Signature + Microsoft's behaviour engine | Behavioural rules + correlation + threat intel |
| Encoded PowerShell | Catches the well-known patterns | Same |
| LOLBins (mshta/regsvr32/rundll32) | Catches obvious; misses subtle | Catches by pattern + parent-child context |
| AMSI bypass keywords | Catches most | Catches the same + escalates score |
| Recon burst (whoami; net user; ipconfig) | Each command is normal IT activity → no alert | Aggregates into a single incident |
| Slow brute force | Each 4625 is just a typo → no alert | Sliding-window counter → incident |
| Nested process trees | Limited depth | Ancestry-aware rules |
| Mass file modifications | No ransomware-specific aggregation | Yes (FIM burst rule) |
| Multi-incident correlation | No | Yes (6 chain rules) |
| Open-source / inspectable | No | Yes |

### vs Wazuh / OSSEC (open-source HIDS)

| Aspect | Wazuh | FortiSec v2 |
|---|---|---|
| Deployment effort | Heavy (ELK stack) | Light (one container set + uvicorn) |
| Endpoint agent footprint | ~ 100 MB+ | ~ 50 MB |
| Behavioural detection | YARA + custom rules | Plugin-based Python rules with shared `_lib/` |
| Process tree | Not native | Native, ancestry-aware |
| Correlation across incidents | Limited | 6 chain rules + 30 s correlation worker |
| MITRE heat-map | Add-on integration | Built in |
| Threat-intel hydration | Add-on | Built in (URLhaus + ThreatFox) |
| Active response (kill/quarantine) | Yes (via active-response scripts) | Yes (built-in command channel) |
| Sysmon integration | Yes (manual) | Yes (installer bundles it) |
| Multi-org | Strong | Single-tenant |
| Production scale | Enterprise | Up to ~ 500 endpoints |

### vs Commercial EDR (CrowdStrike / SentinelOne / Defender for Endpoint)

The commercial vendors win on: kernel-mode tamper resistance, ML detection breadth, cloud-scale data lakes, 24/7 managed SOC option, code-signing, signed agent binaries, and account management.

FortiSec wins on: cost (zero licensing), source visibility, learning value, deployability on existing hardware, no vendor lock-in, and full inspectability of every detection rule.

For environments where commercial EDR is structurally unaffordable — a small clinic, a regional government office, a college department, a startup — FortiSec changes the question from "EDR or nothing?" to "self-hosted EDR or commercial EDR?"

---

*For deeper architecture, KPIs, and academic context see [PROJECT_REPORT.md](academic/PROJECT_REPORT.md). For step-by-step ops procedures see [SETUP_AND_OPERATIONS.md](SETUP_AND_OPERATIONS.md).*
