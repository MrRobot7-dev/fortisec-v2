# FortiSec v2 — Endpoint Detection and Response Platform

**A self-hosted, threat-informed EDR for Windows endpoints.**

---

## Table of Contents

1. [Project Identity](#1-project-identity)
2. [Abstract / Executive Summary](#2-abstract--executive-summary)
3. [Problem Statement](#3-problem-statement)
4. [Originality and Novelty](#4-originality-and-novelty)
5. [Methodology](#5-methodology)
6. [Technology Stack](#6-technology-stack)
7. [System Architecture and Block Diagrams](#7-system-architecture-and-block-diagrams)
8. [How It Works — Technical Walkthrough](#8-how-it-works--technical-walkthrough)
9. [Detection Techniques](#9-detection-techniques)
10. [Key Features](#10-key-features)
11. [File-by-File Reference](#11-file-by-file-reference)
12. [Comparative Analysis with Existing Solutions](#12-comparative-analysis-with-existing-solutions)
13. [SWOT Analysis](#13-swot-analysis)
14. [Key Performance Indicators (KPIs)](#14-key-performance-indicators-kpis)
15. [Feasibility Analysis](#15-feasibility-analysis)
16. [Financial Viability](#16-financial-viability)
17. [Societal and Market Impact](#17-societal-and-market-impact)
18. [Implementation Process](#18-implementation-process)
19. [Limitations](#19-limitations)
20. [Conclusion](#20-conclusion)
21. [Future Scope](#21-future-scope)
22. [References](#22-references)

---

## 1. Project Identity

| Field | Value |
|---|---|
| **Name** | FortiSec v2 |
| **Type** | Endpoint Detection and Response (EDR) platform |
| **Architecture** | Distributed: Go agent + centralised Python/FastAPI manager + Sysmon telemetry |
| **Target OS (agent)** | Windows 10 / 11 (extensible) |
| **License model** | Self-hosted, open-source-style; no commercial dependencies |
| **Scale target** | Single SOC analyst, 1–500 endpoints, 16 GB-laptop deployable |
| **Detection corpus** | 36 behavioural rules + 6 correlation chain rules + threat-intel IOC matching across 4 indicator types |
| **MITRE coverage** | ~50 techniques across 11 tactics (~40 % Enterprise matrix coverage) |
| **Response capabilities** | Process termination, file quarantine, control-channel ping; OpenC2 export |
| **Interoperability** | STIX 2.1 incident/IOC export; OpenC2 command serialisation |
| **Endpoint hardening** | Captive-portal-aware transport, deterministic machine ID, NSSM-wrapped service, watchdog auto-restart, binary ACL |
| **Backend hardening** | Per-agent rate limiting, event retention sweep, daily digest email, false-positive suppression DB, JWT-secret startup checks |
| **Demo automation** | 10-stage kill-chain trigger script including patterns Defender cannot detect |
| **Deployment artefact** | Single-step PowerShell installer (`installer/install-fortisec.ps1`) with Sysmon, NSSM, hardening; tested across two physical laptops. SHA-256-verified `bootstrap-fortisec.ps1` and packaging scripts (`scripts/package-fortisec-stage.ps1`, `scripts/package-server-source.ps1`) for GitHub-release / Group-Policy distribution |
| **Test corpus** | 149 passing tests across detection, correlation, API auth, STIX/OpenC2 export, and security (rate limit, suppression, digest, metrics) |

---

## 2. Abstract / Executive Summary

FortiSec v2 is a **self-hosted Endpoint Detection and Response (EDR) platform** that captures Windows telemetry, applies behavioural and threat-intelligence-based detection logic, correlates multi-incident attack chains, and gives an analyst the tools to investigate and respond from a unified dashboard. It closes the full kill-chain: **collect → detect → correlate → investigate → respond → export**.

Architecturally, it consists of a Go-language agent that streams events from native Windows Event Log channels (Security, System) **plus Microsoft-Windows-Sysmon/Operational** to a Python/FastAPI manager backed by PostgreSQL 16 and Redis 7. Sysmon integration unlocks network connection telemetry (Event 3), DNS queries (Event 22), image loads (Event 7), process injection signals (Event 8), and protected-process access (Event 10) — collectively raising MITRE coverage from ~30% to ~40% of the Enterprise matrix.

The manager runs an asynchronous detection pipeline on Redis Streams with **36 behavioural rules and a 6-rule correlation engine** that links incidents into named attack chains (BruteForce→Success, Recon→Lateral, Persistence→PrivEsc, C2→Exfil, Ransomware Kill Chain, Full Kill Chain). It maintains a curated indicator-of-compromise (IOC) database refreshed from public threat-intelligence feeds, supports a bidirectional command channel for active response, and exposes **STIX 2.1 / OpenC2 export** so incidents and IOCs can be ingested by downstream SIEM/SOAR.

A Jinja2 dashboard provides analyst workflows: incident lifecycle, MITRE ATT&CK coverage heat-mapping, process-tree reconstruction, retroactive threat hunting across 30 days of history, attack-chain visualisation, false-positive suppression management, and contextual response actions.

Production-readiness work has been completed in **Phase 6 (endpoint + backend hardening)** and **Phase 7 (college pilot deployment)** — captive-portal probing, optional corporate-CA TLS bundle, deterministic machine ID hashing (Deep-Freeze / reimaging survival), NSSM-wrapped Windows service, watchdog scheduled task, binary ACL hardening, per-agent rate limiting, event retention sweep, daily incident digest email, and a defended baseline against backend compromise (JWT-secret refusal, login lockout, audited admin actions).

The project demonstrates the architectural and operational patterns of a commercial EDR at a footprint that fits on a 16 GB laptop. The remaining gaps to a commercial product are scope and budget concerns — kernel-mode tamper protection, commercial threat-intel licensing, ML-based detection, 24×7 managed SOC integration — not architectural deficiencies.

---

## 3. Problem Statement

### 3.1 The cybersecurity-tooling gap for small organisations

Endpoint compromise remains the dominant initial-access vector in enterprise breaches. According to the **Verizon 2024 Data Breach Investigations Report (DBIR)**, 74 % of breaches involved a human element, with most chains pivoting through endpoint malware execution within minutes of initial click. Yet commercial EDR platforms — CrowdStrike Falcon, SentinelOne Singularity, Microsoft Defender for Endpoint — are priced and packaged for enterprise SOC teams with multi-year licences, dedicated infrastructure, and headcount commitments that small businesses, educational institutions, and individual researchers cannot meet.

The result is a two-tier reality:

- **Large organisations** have deep telemetry, behavioural detection, threat-intel enrichment, and rapid response.
- **Small organisations and learners** have native antivirus only — signature-based, reactive, and blind to behavioural attacks (living-off-the-land binaries, encoded PowerShell, registry-based persistence, fileless malware).

### 3.2 Specific gaps targeted by FortiSec v2

| Gap | Impact | FortiSec v2 response |
|---|---|---|
| No affordable behavioural detection | LOLBin/PowerShell attacks pass undetected | 36 rules + 6 correlation chains covering 11 MITRE tactics from Initial Access to Impact |
| No network / DNS telemetry on Windows | Egress and C2 channels invisible | Sysmon integration provides Event 3 (network), Event 22 (DNS), Event 7 (image load), Event 8 (process injection) |
| No threat-intel enrichment | Known-bad IOCs from public feeds aren't applied | Live ingestion of URLhaus + ThreatFox, ~10K+ active IOCs with 30-day retro-hunt |
| No multi-incident correlation | Each detection isolated from the larger attack story | 6 correlation rules link incidents into named attack chains visible at `/chains` |
| No investigation tooling | Analyst sees alerts but no context | Process tree, evidence tab, agent timeline, retroactive hunt |
| No active response | Detection without response = monitoring, not EDR | Bidirectional command channel: kill, quarantine; OpenC2-serialisable |
| No SIEM/SOAR interoperability | EDR data trapped inside its dashboard | STIX 2.1 incident/IOC export + OpenC2 command export at `/api/v1/export/*` |
| No MITRE coverage view | Can't reason about detection breadth | ATT&CK heat-map across all 11 tactics, click-through to filtered incidents |
| No false-positive lifecycle | Operators bury actionable alerts in noise | Suppression DB with hostname/user/process/regex matching + hit counters |
| Black-box vendor tooling | Educational value is zero | Every detection rule, every query, every API is auditable source |

### 3.3 Research question

> Can a single developer, on a 16 GB laptop, build a functioning EDR platform that demonstrates the architectural patterns and security capabilities of commercial offerings, using only open-source components and free public threat-intelligence feeds?

FortiSec v2 answers this affirmatively.

---

## 4. Originality and Novelty

FortiSec v2 is not a re-implementation of a single commercial product, nor a fork of an existing open-source EDR. It is an original synthesis of well-known architectural patterns and detection techniques into a single coherent system designed for **transparency, learnability, and small-deployment fit**.

Originality breaks down across three axes:

### 4.1 Architectural originality

- **Telemetry pipeline** uses a hybrid PostgreSQL-as-source-of-truth + Redis-Stream-as-async-bus model that decouples ingestion latency (HTTP returns 202 in ~7 ms) from detection latency (Redis consumer group processes events asynchronously). This combination is unusual at small scale; most open-source EDRs either persist directly and run synchronous detection (introducing back-pressure on agents) or use heavier message queues (Kafka, RabbitMQ) that overcomplicate single-laptop deployment.

- **In-agent process-tree cache** running ahead of the backend means every Event 4688 carries its full ancestry chain to the manager *with the original event*, eliminating the expensive backend join that other open-source EDRs perform when reconstructing process lineage.

- **Retroactive hunting** built directly into IOC creation is rare even in commercial mid-tier EDRs and is the project's most distinctive analytical feature.

### 4.2 Detection originality

While the individual rules use industry-known indicators, the *ancestry-aware enhancement* of the parent-child rule (firing on full chain matches, not just immediate parents) and the *graceful indirect-chain scoring* (−10 points for grandparent matches) are non-trivial design choices that improve detection fidelity without inflating false-positive volume.

### 4.3 Pedagogical originality

Every detection rule is a single Python class no larger than 100 lines. Every API endpoint maps directly to a SQL query that an analyst can read. Every MITRE technique reference is a one-line dictionary entry. The codebase is intentionally engineered to be **read-through-able by a single developer in under a working day** — an explicit educational property no commercial EDR offers.

---

## 5. Methodology

### 5.1 Development methodology

Iterative, vertical-slice delivery. Each "slice" is a sequential step that delivers visible end-to-end functionality before moving on:

- **Bottom-up infrastructure** (config → DB → auth) before any business logic.
- **Detection engine plumbing** (base class, registry, worker) before any actual rules.
- **One rule end-to-end** (encoded-PowerShell from event ingestion to incident creation) before adding rule depth.
- **Demo-ready states** (Week 4, 7, and 12) defined as natural pause points where the system is presentable and complete-enough to show.

### 5.2 Detection methodology

Three complementary detection paradigms operating on the same event stream:

1. **Behavioural rules.** Single-event evaluation against pre-coded patterns (encoded PowerShell, brute force, parent-child chains, token elevation, suspicious services, registry persistence). Each rule is a `DetectionRule` plugin discovered automatically at startup.

2. **Threat-intelligence matching.** Every event's hashes, IPs, and domains are checked against a Redis-backed IOC cache. Matches produce incidents tagged with the IOC source and severity.

3. **Retroactive hunting.** When a new IOC is added, a background task scans the prior 30 days of events for historical matches and back-fills incidents.

### 5.3 Engineering methodology

- **Async-first.** Every I/O path is `async`/`await`; SQLAlchemy 2.0 async with `asyncpg`, `aioredis` for Redis, FastAPI's native async runtime. No blocking calls in the hot path.
- **Plugin architecture for rules.** New rules are dropped into `app/detection/rules/` and auto-discovered by the registry. No registration code, no central switch statement.
- **JSONB + GIN indexes** for flexible event schema without sacrificing query performance.
- **Audit-by-default.** Every state-changing administrative action writes to `audit_logs` synchronously inside the same DB transaction that effects the change.
- **Test-after-stable.** Unit tests added once the public interfaces stabilised. The current corpus stands at **149 tests** across detection, correlation, API auth, STIX/OpenC2 export, and security (rate limit, suppression, digest, metrics).

---

## 6. Technology Stack

### 6.1 Backend

| Layer | Technology | Version | Rationale |
|---|---|---|---|
| Web framework | FastAPI | 0.115 | Native async, automatic OpenAPI, Pydantic validation |
| ASGI server | Uvicorn | 0.30 | Production-grade async server |
| ORM | SQLAlchemy | 2.0.35 (async) | First-class async, modern declarative API |
| DB driver | asyncpg | 0.29 | Fastest Python Postgres driver |
| Migrations | Alembic | 1.13 | De-facto SQLAlchemy migration tool |
| DB engine | PostgreSQL | 16 | JSONB + GIN indexes, async, mature |
| Cache / Queue | Redis | 7 | Streams (queue), sets (IOC cache), counters (brute force) |
| Async Redis client | redis-py | 5.1 with `hiredis` | Native async, fastest pure-Python parser |
| Auth — passwords | passlib + bcrypt | 1.7.4 / 4.2.1 | Industry-standard password hashing |
| Auth — tokens | python-jose | 3.3 | JWT signing/verification |
| Validation | Pydantic | 2.9 | Type-safe request/response models |
| Settings | pydantic-settings | 2.5 | Env-driven config |
| Logging | structlog | 24.4 | Structured JSON output |
| HTTP client | httpx | 0.27 | Async client for OSS feed fetching |
| Templates | Jinja2 | 3.1 | Server-side HTML rendering |
| Testing | pytest + pytest-asyncio | 8.3 / 0.24 | Async-aware test runner |

### 6.2 Agent

| Component | Technology | Rationale |
|---|---|---|
| Language | Go 1.21+ | Single binary, low footprint, native Windows API access |
| Windows API | `golang.org/x/sys/windows` | Event Log subscriptions, kernel events |
| Config | `gopkg.in/yaml.v3` | Human-editable YAML config |
| Build target | Windows AMD64 | Primary EDR platform |

### 6.3 Frontend

Server-rendered Jinja2 templates with vanilla JavaScript for interactivity. No build pipeline, no framework. This is a deliberate choice — keeps the surface area small and the dashboard immediately editable.

### 6.4 Infrastructure

| Component | Technology |
|---|---|
| Container orchestration | Docker Compose |
| Containers | postgres:16, redis:7 (backend is run separately via uvicorn / Python) |
| OS host | Windows 11 (development) — backend portable to Linux |

### 6.5 External services

| Service | Purpose | Cost |
|---|---|---|
| abuse.ch URLhaus | Malware-distribution-URL feed (~10K active IOCs) | Free, no auth |
| abuse.ch ThreatFox | IOC feed (hashes/IPs/domains, ~700K cumulative) | Free, no auth |

---

## 7. System Architecture and Block Diagrams

### 7.1 High-level architecture

```mermaid
graph TB
    subgraph "Endpoint (Windows)"
        AC[Agent Collectors<br/>EventLog · FIM · ProcTree]
        BUF[Ring Buffer<br/>5000 events]
        TRX[HTTPS Transport<br/>retry + batch]
        CMD[Command Executor<br/>kill · quarantine · ping]
        AC --> BUF --> TRX
        CMD -.poll.-> TRX
    end

    subgraph "Manager (Backend)"
        API[FastAPI<br/>API key + JWT auth]
        ING[Ingestion Service]
        STREAM[(Redis Stream<br/>fortisec:events)]
        WORKER[Detection Worker]
        ENGINE[Detection Engine<br/>+ Rule Registry]
        IOC_CACHE[(Redis Sets<br/>IOC cache)]
        IM[Incident Manager]
        DB[(PostgreSQL<br/>events · incidents · iocs · agents)]
        FEEDS[OSS Feed Ingester<br/>URLhaus · ThreatFox]
        MON[Agent Monitor]

        API --> ING
        ING --> DB
        ING --> STREAM
        STREAM --> WORKER
        WORKER --> ENGINE
        ENGINE --> IOC_CACHE
        ENGINE --> IM
        IM --> DB
        FEEDS --> DB
        FEEDS --> IOC_CACHE
        MON --> DB
    end

    subgraph "Analyst"
        BROWSER[Dashboard<br/>Jinja2 + JS]
    end

    TRX -- batch ingest --> API
    BROWSER -- JWT --> API
```

### 7.2 Telemetry pipeline (data-plane)

```
┌─────────────────────────────────────────────────────────────────────┐
│                          AGENT (per endpoint)                        │
│                                                                      │
│  EventLog ──┐                                                        │
│             ├─► Ring Buffer ──► HTTPS Batch (every 10s) ──┐          │
│  FIM     ──┤                                              │          │
│             │                                              │          │
│  ProcTree──┘                                              │          │
│  (records ancestry on every 4688)                          │          │
└────────────────────────────────────────────────────────────┼─────────┘
                                                             ▼
┌────────────────────────────────────────────────────────────────────┐
│                   POST /api/v1/events/ingest/batch                  │
│                          (X-Agent-Key auth)                         │
│                                                                     │
│   ┌─────────────┐    ┌──────────────┐    ┌─────────────────────┐    │
│   │ INSERT into │ ─► │ XADD to      │ ─► │ Return 202 Accepted │    │
│   │ PostgreSQL  │    │ Redis Stream │    │   (~7ms total)      │    │
│   └─────────────┘    └──────────────┘    └─────────────────────┘    │
└─────────────────────────────────────────────────┬───────────────────┘
                                                  │
                              (async — never blocks ingestion)
                                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│              DETECTION WORKER (Redis Stream consumer group)         │
│                                                                     │
│   For each event:                                                   │
│     1. Load all rules from registry                                 │
│     2. Pre-filter by event_type                                     │
│     3. For each matching rule: rule.evaluate(event, context)        │
│     4. Each DetectionResult → IncidentManager.handle_detection()    │
│     5. XACK the Redis message                                       │
└─────────────────────────────────────────────────┬───────────────────┘
                                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                      INCIDENT MANAGER                                │
│                                                                     │
│   Look for existing open incident:                                  │
│     - Same rule + agent + within 5 min                              │
│   ├── Match: increment count, escalate severity, link event         │
│   └── No match: create new incident                                 │
│                                                                     │
│   Result: Incident row + IncidentEvent join row(s) in PostgreSQL    │
└────────────────────────────────────────────────────────────────────┘
```

### 7.3 Command pipeline (control-plane)

```mermaid
sequenceDiagram
    participant A as Analyst
    participant D as Dashboard
    participant API as Backend API
    participant DB as PostgreSQL
    participant AGT as Agent

    A->>D: Click "Kill PID 0x1234"
    D->>API: POST /agents/{id}/commands<br/>(JWT, role=admin)
    API->>DB: INSERT INTO commands (status='pending')
    API-->>D: 201 Created (id, queued)
    D-->>A: "✓ Queued"

    Note over AGT: every 10s
    AGT->>API: GET /commands/poll<br/>(X-Agent-Key)
    API->>DB: SELECT pending; UPDATE → 'sent'
    API-->>AGT: [Command{kill_process, pid:0x1234}]

    AGT->>AGT: Execute taskkill /F /PID
    AGT->>API: POST /commands/{id}/ack<br/>(status='executed', result)
    API->>DB: UPDATE status, result, completed_at
    API->>DB: INSERT audit_log

    Note over A: Refreshes timeline → sees executed status
```

### 7.4 Detection rule plugin architecture

```
                    app/detection/registry.py
                              │
                              ▼
     ┌───────────────── discover_rules() ─────────────────┐
     │  Walks app/detection/rules/, imports each module,  │
     │  finds DetectionRule subclasses, instantiates.     │
     └────────────────────────┬───────────────────────────┘
                              │
       ┌──────────────┬───────┼───────┬───────────┬──────────────┐
       ▼              ▼       ▼       ▼           ▼              ▼
  encoded_         brute_  parent_ token_      registry_     ioc_match
  powershell.py    force   child   elevation   persistence   .py
                   .py     .py     .py         .py
                   suspicious_service.py
                              │
                              ▼
                    Each implements:
                       name (property)
                       description (property)
                       event_types (property)
                       async evaluate(event, context) → DetectionResult | None
```

### 7.5 IOC subsystem

```
┌──────────────────────────────────────────────────────────────────┐
│                    OSS FEEDS (every 6 hours)                      │
│                                                                    │
│   abuse.ch URLhaus ──┐                                            │
│                      ├──► ioc_feeds.py (parser + bulk upsert)     │
│   abuse.ch ThreatFox ┘                                            │
└─────────────────────────────────┬────────────────────────────────┘
                                  ▼
                  PostgreSQL `iocs` table (source of truth)
                                  │
                                  ▼
                  ioc_service.load_cache()
                                  │
                                  ▼
                  ┌────────────────────────────┐
                  │   Redis sets (hot cache)   │
                  │   fortisec:iocs:sha256     │
                  │   fortisec:iocs:md5        │
                  │   fortisec:iocs:ip         │
                  │   fortisec:iocs:domain     │
                  └─────────┬──────────────────┘
                            │
                  ┌─────────┴──────────────┐
                  ▼                        ▼
         IOCMatchRule.evaluate()   ioc_hunting.hunt_ioc()
         (real-time, per event)    (retroactive on add)

         Hourly: ioc_expiry.py deactivates expired IOCs and
                  removes them from the cache.
```

### 7.6 Database ER diagram

```mermaid
erDiagram
    AGENTS ||--o{ EVENTS : reports
    AGENTS ||--o{ INCIDENTS : raises
    AGENTS ||--o{ COMMANDS : targets
    INCIDENTS ||--o{ INCIDENT_EVENTS : groups
    EVENTS ||--o{ INCIDENT_EVENTS : evidences
    USERS ||--o{ AUDIT_LOGS : performs

    AGENTS {
        UUID id PK
        string hostname
        string ip_address
        string status
        datetime last_heartbeat
        jsonb tags
    }
    EVENTS {
        UUID id PK
        UUID agent_id FK
        datetime timestamp
        string event_type
        int event_id
        float severity_score
        jsonb details
    }
    INCIDENTS {
        UUID id PK
        UUID agent_id FK
        string rule_name
        string severity
        float risk_score
        string status
        string mitre_technique
        jsonb incident_metadata
    }
    INCIDENT_EVENTS {
        UUID incident_id FK
        UUID event_id FK
    }
    USERS {
        UUID id PK
        string email
        string role
    }
    IOCS {
        UUID id PK
        string ioc_type
        string value
        string severity
        string source
        bool is_active
        int hit_count
    }
    COMMANDS {
        UUID id PK
        UUID agent_id FK
        string command_type
        jsonb parameters
        string status
        jsonb result
    }
    AUDIT_LOGS {
        UUID id PK
        datetime timestamp
        string action
        string user_id
        jsonb details
    }
```

---

## 8. How It Works — Technical Walkthrough

### 8.1 Agent lifecycle

1. **Startup.** Agent reads `agent.yaml`. If `api_key` is empty, calls `POST /api/v1/agents/register` (anonymous endpoint), receives a one-time API key, persists it back to disk with mode 0600.
2. **Collectors start.** Three goroutines:
   - **EventLog collector** subscribes to Windows Event Log channels (Security, System) using `wevtapi.dll` calls (`EvtSubscribe`, `EvtNext`, `EvtRender`). Renders events as XML, parses, normalises field names (e.g. `NewProcessName` → `process_name`), and pushes onto the ring buffer.
   - **FIM collector** polls configured paths (`C:\ProgramData`, `C:\Windows\System32\drivers\etc`) every 5 s, computes SHA-256 of files <10 MB, and emits `FIM` events on changes.
   - **Process tree cache** (in-memory). Every 4688 event records `{pid, parent_pid, name}` into a 10 K-entry LRU map. Before the event is buffered, the cache walks parent pointers to build an `ancestry` array attached to the event.
3. **Flush loop.** Every 10 s, drains up to 20 events from the ring buffer and POSTs them as a batch to `/api/v1/events/ingest/batch`. On 5xx errors, exponential backoff (1 → 2 → 4 → 8 → 16 → 30 s cap, 5 retries). On failure, events are re-buffered.
4. **Heartbeat loop.** Every 60 s posts buffer depth, dropped count, and uptime to `/api/v1/agents/heartbeat`.
5. **Command poller.** Every 10 s calls `GET /api/v1/commands/poll`. The backend atomically marks pending commands as `sent` and returns them. Each command is dispatched to a handler goroutine; the result is acked via `POST /api/v1/commands/{id}/ack`.

### 8.2 Backend ingestion path

```
POST /api/v1/events/ingest/batch
  ↓
get_authenticated_agent()  ──► SHA-256(X-Agent-Key) → SELECT FROM agents WHERE api_key_hash = ?
  ↓
ingest_event_batch(agent, events_data, db)
  ├─ For each event:
  │    INSERT INTO events (id, agent_id, timestamp, event_type, event_id, details)
  ├─ UPDATE agents SET last_heartbeat = NOW(), status = 'active'
  ├─ COMMIT  (single transaction for entire batch)
  └─ For each event id:
       XADD fortisec:events * payload "<json>" event_id "<uuid>" agent_id "<uuid>"
  ↓
Return {"status": "accepted", "count": N, "event_ids": [...]}
```

The single-commit batch insertion + post-commit Redis enqueue avoids the original per-event-commit anti-pattern that introduced session-state corruption.

### 8.3 Detection worker

A `start_detection_worker(worker_id)` task runs in the FastAPI lifespan. Each worker:

1. Joins consumer group `detection-workers` on stream `fortisec:events`.
2. Reads up to 10 messages per poll with `XREADGROUP`.
3. For each event:
   - Builds a `DetectionContext(db_session, redis_client, agent_id, settings)`.
   - Calls `run_detection_pipeline(event, context)` which iterates the rule registry, pre-filters by `event_types`, wraps each rule in `try/except`, and collects `DetectionResult` instances.
   - For each `DetectionResult`, calls `incident_manager.handle_detection_result()`.
4. `XACK`s the message regardless of detection outcome (events are not re-tried — detection logic must be idempotent and crash-safe).

### 8.4 Incident lifecycle

```
DetectionResult
  ↓
handle_detection_result(result, event_id, agent_id, db)
  ↓
  Look for open Incident WHERE
    rule_name = result.rule_name
    AND agent_id = agent_id
    AND status IN ('Open', 'Investigating')
    AND last_seen >= NOW() - 5 min
  ↓
  ┌─────────── Found ────────────┐    ┌────── Not found ─────┐
  │ event_count += 1             │    │ INSERT new Incident   │
  │ last_seen = NOW()            │    │ first_seen=NOW()      │
  │ Escalate severity if higher  │    │ severity, risk_score  │
  │ Update risk_score (max)      │    │ from result           │
  └──────────┬───────────────────┘    └──────────┬───────────┘
             ↓                                    ↓
      INSERT incident_events (incident_id, event_id)
             ↓
                          COMMIT
```

### 8.5 Authentication and authorisation

Two distinct auth models:

- **Agents** authenticate with API keys: a 32-byte random token prefix `fsec_` issued once at registration. The server stores SHA-256(key); the agent sends raw key in `X-Agent-Key` on every request.
- **Analysts** authenticate with email/password. The login endpoint returns a 60-min access JWT (HS256) carrying `sub` (email), `role`, `type=access`, plus a 7-day refresh token. API requests use the `Authorization: Bearer <token>` header, while HTML page routes use a cookie-stored access token. At backend startup, default demo users (`admin@fortisec.local`, `analyst@fortisec.local`, `viewer@fortisec.local`) are seeded if missing.

RBAC enforces three roles:
- `admin` — all operations including command issuance.
- `analyst` — incident lifecycle, IOC management.
- `viewer` — read-only.

Every state-changing administrative action writes to `audit_logs` synchronously inside the same transaction.

### 8.6 IOC cache hydration and matching

On startup, `load_ioc_cache()` walks the `iocs` table (where `is_active=true` and not expired) and pushes each value into the corresponding Redis set (`fortisec:iocs:<type>`). Detection-time matching is then a single `SISMEMBER` call (~0.1 ms). On manual add or feed import, the cache is updated incrementally.

The `IOCMatchRule` walks each event's details, checking known field names (`sha256`, `source_ip`, `destination_ip`, `domain`, …) against their respective set. On a hit, it pulls the full IOC record from PostgreSQL (rare path) for severity, source, and description, then increments `hit_count` and emits a `DetectionResult`.

### 8.7 Retroactive hunting

When a new IOC is created via `POST /api/v1/iocs/`, the API endpoint dispatches `asyncio.create_task(hunt_ioc(...))`. The hunt query:

```sql
SELECT * FROM events
WHERE timestamp >= NOW() - INTERVAL '30 days'
  AND (
        lower(details->>'sha256') = :value
     OR lower(details->>'source_ip') = :value
     OR ... (per IOC type)
      )
ORDER BY timestamp DESC
LIMIT 500;
```

Matching events are grouped by agent (one synthetic incident per agent), tagged `retroactive=true`, and back-linked to the matching events via `incident_events`. The Evidence panel surfaces these as "RETRO HUNT" badged incidents.

### 8.8 Command channel

Pending commands sit in the `commands` table. The agent's poll endpoint is intentionally **not** under `/agents/*` (which would collide with `/agents/{agent_id}` dynamic routing) — instead `GET /api/v1/commands/poll` and `POST /api/v1/commands/{id}/ack`. The backend identifies the agent from the `X-Agent-Key` header, returns its pending commands, and atomically marks them `sent` to prevent re-delivery. Acks update status (`executed` or `failed`), record `result`, and write an audit-log entry.

The agent maps each command type to a Go handler:
- `ping` — returns hostname + OS + timestamp; verifies channel.
- `kill_process` — `taskkill /F /PID <decoded>`. Accepts `pid` (hex string, e.g. `"0x1234"`) or `pid_decimal` (integer).
- `quarantine_file` — `os.Rename` (or read+write+delete fallback) into `C:\ProgramData\FortiSec\Quarantine\<timestamp>_<basename>.qfile`, mode 0600.

---

## 9. Detection Techniques

### 9.1 Behavioural rules

The detection corpus consists of **36 behavioural rules** plus the threat-intelligence IOC matcher, grouped by MITRE tactic. Every rule is auto-discovered by `app/detection/registry.py` at startup — adding a new rule is a single file drop into `app/detection/rules/`. Rules share a `_lib/` library of compiled regex patterns, LOLBin frozensets, additive-scoring helpers, and namespaced Redis key builders so new rules stay short and consistent.

#### Execution

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Encoded PowerShell Execution | 4688 | Detect `-EncodedCommand`/`-e` flag with PowerShell | T1059.001 | Medium → Critical |
| Cmd Shell Execution | 4688 | cmd.exe with `/c`, `/k`, chained operators, encoded args | T1059.003 | Low → High |
| Script Host Execution | 4688 | wscript/cscript executing `.vbs` / `.js` / `.wsf` / `.wsh` | T1059.005, T1059.007 | Medium → Critical |
| Suspicious Parent-Child Execution | 4688 | Office/script-host/browser/WMI → shell chains, ancestry-aware | T1204.002, T1059.001, T1047 | Medium → Critical |
| Scheduled Task Created | 4688 | schtasks.exe `/create` with suspicious targets | T1053.005 | Medium → Critical |

#### Persistence

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Registry Persistence Detected | 13 / 4657 | Run / RunOnce / Winlogon key modifications | T1547.001 | Medium → Critical |
| Suspicious Service Installation | 7045 | Service image referencing powershell/cmd/temp paths | T1543.003 | Medium → High |
| Local Account Created | 4720 / 4688 | Native event 4720 OR `net user /add` via 4688 | T1136.001 | High |
| Startup Folder Modification | FIM | File creation in `\Programs\Startup\` | T1547.009 | Medium → Critical |
| IFEO Hijack Detected | 13 / 4657 | Image File Execution Options `Debugger` value | T1546.012 | Critical |

#### Privilege Escalation

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Token Elevation Detected | 4672 | Dangerous privilege grants (`SeDebugPrivilege`, …) | T1134 | High → Critical |
| UAC Bypass Attempt | 4688 | Auto-elevator (`fodhelper`, `computerdefaults`, …) spawning a shell | T1548.002 | Critical |
| Group Membership Modified | 4732 / 4688 | Member added to privileged local group | T1098 | High → Critical |

#### Defense Evasion

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| LOLBin: mshta.exe Abuse | 4688 | mshta with `vbscript:` / `javascript:` / remote URL | T1218.005 | High |
| LOLBin: regsvr32.exe Abuse | 4688 | "Squiblydoo" pattern (`/i:http`, `scrobj.dll`) | T1218.010 | Critical |
| LOLBin: rundll32.exe Abuse | 4688 | rundll32 invoking inline script or known LOLBaS DLLs | T1218.011 | High |
| Event Log Clearing | 1102 / 4688 | Native event 1102 OR `wevtutil cl` / `Clear-EventLog` | T1070.001 | High → Critical |
| Security Tool Disabled | 4688 | taskkill / sc stop targeting AV / EDR / monitoring tools | T1562.001 | Critical |
| **AMSI Bypass Attempt** (DE-03) | 4688 | `AmsiUtils`, `amsiInitFailed`, `Marshal.Copy`, `AMSI.dll` keyword patterns in PowerShell command lines | T1562.001 | High → Critical |

#### Credential Access

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Brute Force Attempt | 4625 | Redis sliding-window count per (user, source_ip) | T1110.001 | Medium → Critical |
| LSASS Memory Dump Attempt | 4688 / FIM | `comsvcs.dll MiniDump`, ProcDump on lsass, `.dmp` file creation in monitored paths | T1003.001 | Critical |
| Browser Credential Theft Attempt | 4688 | Reference to Chrome/Edge/Firefox `Login Data`, known stealer names | T1555.003 | High → Critical |
| **Mimikatz Credential Theft Keywords** (CRED-02) | 4688 | `sekurlsa::logonpasswords`, `lsadump::dcsync`, `kerberos::golden`, `kerberos::ptt` etc.; 4 Critical-override keywords + 6 additive | T1003.001 / T1003.006 / T1558.001/2 / T1550.003 | Always Critical (forced) |

#### Discovery

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Reconnaissance Activity | 4688 | Multi-pattern recon: whoami, net user, ipconfig, netstat, tasklist, systeminfo, … (Redis-backed cluster scoring) | T1033, T1082, T1016, T1049, T1057, T1083, T1087.001, T1018 | Low → High |

#### Lateral Movement

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| RDP Login Detected | 4624 (LogonType 10 only) | Successful RemoteInteractive logon | T1021.001 | Medium |
| **PsExec Lateral Movement** (LM-01) | 4688 | TARGET side: parent `PSEXESVC.exe`. SOURCE side: process name in `{psexec, psexec64, paexec}` with UNC / `/s` / `/h` modifiers | T1021.002 / T1569.002 | High → Critical |

#### Collection

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Archive via Utility | 4688 | 7z / rar / tar / `Compress-Archive` creation | T1560.001 | Medium → High |

#### Command and Control

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Ingress Tool Transfer | 4688 | certutil `-urlcache`, bitsadmin `/transfer`, curl/wget, `Invoke-WebRequest` | T1105 | High → Critical |
| **PowerShell Download Cradle** (EX-06) | 4688 | 7 cradle patterns: IEX+WebClient, IEX+iwr, BITS Transfer, Reflection.Assembly.Load, Add-Type, Base64 decode | T1059.001 / T1105 | Medium → Critical |
| **DNS↔Network Correlation** | Sysmon 22 + 3 | Stateful — DNS query (Event 22) caches `(domain, resolved_ip)` for 5 min; subsequent Event 3 network connection to that IP re-matches against domain-IOC list | T1071.004 | from IOC severity |
| Threat Intel IOC Match | any (incl. Sysmon Event 3 IPs, Sysmon Event 22 domains) | Redis-cached IOC lookup on hashes / IPs / domains | T1071, T1027 | from IOC severity |

#### Impact

| Rule | Event ID | Technique | MITRE | Severity range |
|---|---|---|---|---|
| Shadow Copy Deletion | 4688 | `vssadmin delete shadows`, `wbadmin delete catalog`, `wmic shadowcopy delete`; also SADDs into ransomware precursor key | T1490 | Critical |
| Mass File Modification (Ransomware Signal) | FIM | ≥ 50 file changes in 60 s (Redis-backed sliding window); ransomware-extension boost; SADDs into precursor key | T1486 | Critical |
| Service Stop (Impact) | 4688 | sc/net stop targeting databases, backup, virtualisation | T1489 | High |
| **Ransomware Precursor Composite** (IMPACT-01) | composite | Fires when ≥ 2 of {shadow-copy delete, mass-FIM burst, event-log clear} happen in the same agent within 5 min — links the kill-chain together at the rule layer | T1486 | Critical |

### 9.1.1 Correlation engine (Phase 4)

Single-event rules see slices of an attack. The correlation engine sits one layer up: every newly-created incident is offered to 6 chain rules; matches produce `AttackChain` records visible at `/chains`, with click-through to the constituent incidents.

| Chain rule | Trigger pattern | Tactic span |
|---|---|---|
| `brute_force_success.py` | `BruteForce` incident followed by a successful logon (Event 4624) or RDP login on the same agent within 10 min | Credential Access → Initial Access |
| `recon_lateral.py` | `Reconnaissance` cluster followed by `RDP Login Detected` or `PsExec Lateral Movement` from the same agent within 15 min | Discovery → Lateral Movement |
| `persistence_priv_esc.py` | `Registry Persistence` / `Startup Folder` / `IFEO Hijack` followed by `Token Elevation` / `UAC Bypass` / `Group Membership` within 10 min | Persistence → Privilege Escalation |
| `c2_exfil.py` | `Ingress Tool Transfer` / `PowerShell Download Cradle` / IOC-Match-domain followed by `Archive via Utility` within 20 min | C2 → Collection / Exfiltration |
| `ransomware_kill_chain.py` | IMPACT-01 precursor preceded by RDP login (T1021.001), brute force (T1110.001), or credential dump (T1003.001) on the same agent within 1 h | Initial Access → Credential Access → Impact |
| `full_kill_chain.py` | Discovery + (Execution OR PowerShell) + Persistence + Impact across any time window on the same agent | Any 4-tactic chain |

Chains are deduplicated per `(agent_id, chain_rule)` for the correlation window (Redis-backed) so the same chain doesn't fire repeatedly while the source incidents are still open.

### 9.2 MITRE ATT&CK coverage

**Mapped techniques, in canonical kill-chain order (~50 techniques across 11 tactics, ~40 % of MITRE Enterprise matrix):**

| Tactic | Techniques covered |
|---|---|
| Initial Access | T1078 (Valid Accounts — implicit via brute-force-success chain), T1133 (External Remote Services — implicit via RDP-success chain) |
| Execution | T1059.001 (PowerShell), T1059.003 (Cmd Shell), T1059.005 (Visual Basic), T1059.007 (JavaScript), T1204.002 (Malicious File), T1047 (WMI), T1053.005 (Scheduled Task) |
| Persistence | T1547.001 (Registry Run Keys), T1547.009 (Startup Folder / Shortcut), T1543.003 (Windows Service), T1136.001 (Local Account), T1546.012 (IFEO Injection) |
| Privilege Escalation | T1548.002 (UAC Bypass), T1098 (Account Manipulation) |
| Defence Evasion | T1134 (Token Manipulation), T1027 (Obfuscated Files), T1218.005 (Mshta), T1218.010 (Regsvr32), T1218.011 (Rundll32), T1070.001 (Clear Event Logs), T1562.001 (Disable Tools incl. AMSI Bypass) |
| Credential Access | T1110 (Brute Force), T1110.001 (Password Guessing), T1003.001 (LSASS Memory), T1003.006 (DCSync via Mimikatz keywords), T1555.003 (Browser Credentials), T1558.001 (Golden Ticket), T1558.002 (Silver Ticket), T1550.003 (Pass-the-Ticket) |
| Discovery | T1033 (System Owner), T1082 (System Info), T1083 (File Discovery), T1087.001 (Local Accounts), T1018 (Remote Systems), T1016 (Network Config), T1049 (Network Connections), T1057 (Process Discovery) |
| Lateral Movement | T1021.001 (RDP), T1021.002 (SMB / Admin Shares — PsExec), T1569.002 (Service Execution — PsExec) |
| Collection | T1560.001 (Archive via Utility) |
| Command and Control | T1071 (Application-Layer Protocol), T1071.004 (DNS — via DNS↔Network correlation), T1105 (Ingress Tool Transfer incl. PowerShell Download Cradles) |
| Impact | T1486 (Data Encrypted), T1490 (Inhibit Recovery — Shadow Copy Delete), T1489 (Service Stop), Ransomware Precursor Composite |

The `/mitre` heat-map view colour-codes each technique cell by detection count, making coverage breadth and gaps visually obvious. Cells lit at least once after running `demo/trigger_attack_chain.ps1`: ~ 50.

### 9.3 Demo trigger script

`demo/trigger_attack_chain.ps1` — a single PowerShell script that runs a **10-stage** realistic kill-chain in ~90 seconds. Stages 1–9 walk the standard MITRE order (Discovery → Execution → Persistence → Privilege Escalation → Defence Evasion incl. AMSI bypass → Credential Access incl. Mimikatz keywords → Lateral Movement via PsExec → C2 incl. PowerShell download cradle → Collection → Impact incl. ransomware mass-FIM). Stage 10 specifically exercises *behavioural patterns Microsoft Defender does not catch* — recon bursts, deeply nested process trees, slow brute force, discovery→persistence pivots, and mass FIM writes — to demonstrate the differentiator over signature AV. After stage 10, allow ~30 s for the agent's flush loop; `/incidents` then shows ~30 incidents and `/chains` shows 3+ correlation chains including a full kill chain.

Every command is a real Windows command producing real Event Log / Sysmon entries; FortiSec detects them via the same pipeline that handles production telemetry. The script:

- **Self-cleans:** removes scheduled tasks, registry keys, demo accounts, demo files at the end.
- **Runs as a non-admin user:** destructive commands (event-log clear, vssadmin delete, taskkill of AV) fail without admin, but the *spawn event* fires the rule regardless of execution outcome.
- **Idempotent:** safe to re-run for repeat demos.
- **One-shot:** `powershell -ExecutionPolicy Bypass -File .\demo\trigger_attack_chain.ps1`.
- **Defender-aware:** the script header instructs operators to add the demo folder to Defender exclusions (`Add-MpPreference -ExclusionPath`) before the run; the stage-10 patterns are explicitly chosen for Defender invisibility, so they fire on FortiSec alone.

### 9.3 Risk-scoring model

Every rule emits `risk_score` in 0–100. Heuristics:

- **Base score** = pattern severity (Office→shell chain: 90; PowerShell `-e` flag: 60).
- **Escalation modifiers**: encoded PS adds +15; multiple suspicious indicators in registry value add +10 each.
- **Indirect-chain penalty**: parent-child match via grandparent ancestry rather than immediate parent: −10 (still suspicious, but harder to attribute).
- **Cap**: 95 to leave headroom for explicit "killshot" rules in future.

Severity mapping:
- ≥ 85 → Critical · ≥ 65 → High · ≥ 30 → Medium · else Low.

---

## 10. Key Features

1. **Broad behavioural detection corpus.** 36 single-event behavioural rules covering 11 MITRE tactics from Initial Access to Impact (~40 % of the Enterprise matrix), plus a 6-rule correlation engine for multi-incident attack chains.
2. **Sysmon-powered telemetry.** Native Windows Event Log channels *plus* Microsoft-Windows-Sysmon/Operational — unlocks network connections (Event 3), DNS queries (Event 22), image loads, process injection, and protected-process access. Installer handles Sysmon deployment + config load.
3. **Stateful DNS↔Network correlation.** Sysmon DNS-query events cache `(domain, resolved_ip)` for 5 minutes; subsequent network-connection events match back to the domain — so domain IOCs fire on real outbound traffic, not just text-search of command lines.
4. **Multi-incident correlation engine.** 6 chain rules (BruteForce→Success, Recon→Lateral, Persistence→PrivEsc, C2→Exfil, Ransomware Kill Chain, Full Kill Chain) automatically link related incidents and surface the full attack story at `/chains`.
5. **STIX 2.1 / OpenC2 export.** Incidents, attack chains, IOCs, and response commands are serialisable to industry-standard formats for downstream SIEM/SOAR consumption.
6. **Bidirectional control plane.** Backend can issue commands to agents over HTTPS without inbound connections to the endpoint. Agent polls every 10 s.
7. **Process-tree-aware detection.** Every Event 4688 / Sysmon Event 1 carries its full ancestry from the agent's 10K-entry LRU cache; rules can match on grand-parent chains.
8. **Live threat-intelligence ingestion.** URLhaus + ThreatFox feeds refreshed every 6 h; manual "Refresh Feeds" trigger from the UI. Retroactive 30-day scan when an IOC is added.
9. **MITRE ATT&CK heat-map.** Visual coverage analysis across all 11 tactics, click-through to filtered incidents.
10. **Investigation panel.** Three tabs (Overview · Evidence · Timeline) with drill-down into individual events, expandable raw JSON, and process-tree visualisation.
11. **Contextual response actions.** "Kill Process" and "Quarantine File" buttons appear directly on event cards in the Evidence tab and on every node of the process tree.
12. **Suppression lifecycle (Phase 17).** Analysts can suppress known-good activity by hostname/user/process/regex with optional expiry. Hit counters track suppression effectiveness.
13. **Agent liveness monitoring.** Three-state status (Active / Degraded / Offline) updated every 30 s by the agent monitor.
14. **Audit trail.** Every analyst action (login, status change, command issuance, IOC creation, IOC deletion, suppression add) is logged immutably to `audit_logs`.
15. **Plugin-based detection.** Drop a `.py` file into `app/detection/rules/` — auto-discovered at startup. Shared `_lib/` provides pattern library + scoring helpers.
16. **Ransomware sliding-window + composite detection.** Redis-backed FIM burst counter fires on ≥ 50 file modifications in 60 s; the IMPACT-01 composite rule links it with event-log-clear + shadow-copy-delete + RDP-success into a Ransomware Kill Chain.
17. **One-command demo automation.** `demo/trigger_attack_chain.ps1` runs a 10-stage realistic kill-chain in ~ 90 s including patterns Defender does not detect; self-cleans after; lights up the entire heat-map.
18. **Resilient agent (Phase 16).** 5000-event ring buffer, captive-portal probe, deterministic machine-ID hashing (survives Deep-Freeze reimaging), NSSM-wrapped Windows service, watchdog auto-restart, binary ACL.
19. **Hardened backend (Phase 17).** JWT-secret startup check, default-password refusal, per-agent rate limit, event retention sweep, daily digest email.
20. **JSONB + GIN-indexed events.** Sub-second analytical queries even with millions of events.
21. **Single-installer Windows deployment.** `installer/install-fortisec.ps1` orchestrates Sysmon install, audit-policy enablement, agent service install (via NSSM), and Phase-6 hardening from one elevated PowerShell invocation. Validated end-to-end across two physical laptops.
22. **Distribution toolchain (Phase 19).** `installer/bootstrap-fortisec.ps1` downloads `fortisec-stage.zip` from any HTTPS URL, verifies SHA-256, extracts, and runs the installer in one command — ideal for GitHub-release-driven or college-fileserver-driven rollout. `scripts/package-fortisec-stage.ps1` builds the distributable zip + checksum. `scripts/package-server-source.ps1` builds a secrets-scrubbed backend source archive. `installer/uninstall-fortisec.ps1` provides idempotent removal.
23. **Operations documentation.** `docs/SETUP_AND_OPERATIONS.md` (this report's operational companion) covers pause/resume/uninstall/backend-down behaviour/troubleshooting from procedures that actually worked on real hardware. `docs/operator-runbook.md` covers the day-to-day SOC tasks; `docs/hardening-checklist.md` the production checklist; `docs/privacy-notice.md` the pilot consent template.

---

## 11. File-by-File Reference

### 11.1 Backend — `backend/app/`

#### Top-level

| File | Purpose |
|---|---|
| `main.py` | FastAPI app, lifespan management, lifecycle of detection workers, agent monitor, IOC cache hydration, IOC feed ingester, IOC expiry sweeper. Mounts API router, views router, static files. Seeds default admin user. |
| `config.py` | Pydantic-settings configuration loaded from env (database URL, Redis URL, JWT secret, rate limits, detection-worker count, brute-force thresholds). |
| `views.py` | Server-rendered HTML routes: `/login`, `/dashboard`, `/incidents`, `/events`, `/agents`, `/agents/{id}/timeline`, `/iocs`, `/mitre`, `/logout`. Cookie-based JWT auth. |

#### Database — `app/db/`

| File | Purpose |
|---|---|
| `database.py` | Async SQLAlchemy engine + `AsyncSessionLocal` factory. `get_db()` FastAPI dependency. |
| `models.py` | All 8 ORM models: `Agent`, `Event`, `Incident`, `IncidentEvent`, `User`, `AuditLog`, `Command`, `IOC`. JSONB columns, GIN indexes, composite indexes for hot query patterns. |

#### Authentication — `app/auth/`

| File | Purpose |
|---|---|
| `jwt.py` | JWT creation/decoding, password hashing (bcrypt). |
| `api_keys.py` | Generates `fsec_<32-byte-token>`, stores SHA-256 hash, verifies on lookup. |
| `dependencies.py` | FastAPI deps: `get_current_user` (JWT), `get_authenticated_agent` (API key). |
| `rbac.py` | `require_role(*roles)` dependency for endpoint-level role enforcement. |

#### Detection — `app/detection/`

| File | Purpose |
|---|---|
| `engine.py` | `run_detection_pipeline(event, context)` — iterates registry, applies pre-filters, runs each rule with try/except. |
| `registry.py` | Auto-discovery: walks `rules/` directory, imports modules, instantiates `DetectionRule` subclasses. |
| `worker.py` | Background task — Redis Stream consumer group reader, exactly-once dispatch to engine. |
| `mitre.py` | Static dictionary of MITRE technique IDs → tactic + technique + name. |
| `rules/base.py` | Abstract `DetectionRule` class, `DetectionResult` dataclass, `DetectionContext` dataclass. |
| `rules/_lib/lolbins.py` | Shared frozensets — `OFFICE_PARENTS`, `SHELLS`, `SCRIPT_INTERPRETERS`, `HIGH_RISK_LOLBINS`, `BROWSERS`, `SECURITY_PROCESSES`, `DUMP_TOOLS`, `LATERAL_TOOLS`, `UAC_BYPASS_PARENTS`. |
| `rules/_lib/patterns.py` | Pre-compiled regex library for encoded PS, VSS delete, event-log clear, LSASS dumps, certutil, regsvr32, AMSI, mimikatz, discovery, PS download cradles. |
| `rules/_lib/scoring.py` | `clamp(score, ceiling=95.0)`, `severity_from_score(score)`, additive-score helpers. |
| `rules/_lib/redis_keys.py` | Namespaced Redis key builders — `ransomware_precursor_key`, `discovery_burst_key`, `shadow_delete_key`, `mass_rename_key`, `correlation_chain_key`. |
| `rules/encoded_powershell.py` | Detects PowerShell `-e` / `-EncodedCommand` (T1059.001). |
| `rules/cmd_shell.py` | cmd.exe with automation flags / chained commands (T1059.003). |
| `rules/script_host.py` | wscript / cscript executing .vbs / .js / .wsf (T1059.005, T1059.007). |
| `rules/scheduled_task.py` | schtasks.exe `/create` with suspicious targets (T1053.005). |
| `rules/parent_child.py` | Office / script-host / browser / WMI → shell-spawn chains, ancestry-aware (T1204.002, T1059.001, T1047). |
| `rules/registry_persistence.py` | Run / RunOnce / Winlogon registry modifications (T1547.001). |
| `rules/suspicious_service.py` | Service creation (Event 7045) with suspicious image paths (T1543.003). |
| `rules/local_account_creation.py` | New account via Event 4720 OR `net user /add` (T1136.001). |
| `rules/startup_folder.py` | FIM-driven detection of Startup-folder file drops (T1547.009). |
| `rules/ifeo_hijack.py` | Image File Execution Options `Debugger` registry hijack (T1546.012). |
| `rules/token_elevation.py` | Dangerous privilege grants on Event 4672 (T1134). |
| `rules/uac_bypass.py` | Auto-elevator (`fodhelper`, `computerdefaults`, …) spawning a shell (T1548.002). |
| `rules/group_membership.py` | Member added to privileged local group via 4732 or `net localgroup /add` (T1098). |
| `rules/lolbin_mshta.py` | mshta with `vbscript:` / `javascript:` / remote URL (T1218.005). |
| `rules/lolbin_regsvr32.py` | "Squiblydoo" pattern — `/i:http`, `scrobj.dll` (T1218.010). |
| `rules/lolbin_rundll32.py` | rundll32 with inline script or known LOLBaS DLLs (T1218.011). |
| `rules/event_log_clear.py` | Event 1102 OR `wevtutil cl` / `Clear-EventLog` (T1070.001); SADDs into ransomware precursor key. |
| `rules/disable_security_tools.py` | taskkill / sc stop targeting AV / EDR processes & services (T1562.001). |
| `rules/amsi_bypass.py` | DE-03 — `AmsiUtils`, `amsiInitFailed`, `Marshal.Copy`, `AMSI.dll` keyword patterns (T1562.001). |
| `rules/brute_force.py` | Redis atomic counter on failed-logon (4625) per (user, source_ip) (T1110.001). |
| `rules/lsass_dump.py` | `comsvcs MiniDump`, ProcDump on lsass, `.dmp` FIM detection, mimikatz strings (T1003.001). |
| `rules/browser_credentials.py` | References to Chrome / Edge / Firefox `Login Data`, known stealer names (T1555.003). |
| `rules/mimikatz_keywords.py` | CRED-02 — `sekurlsa::logonpasswords`, `lsadump::dcsync`, `kerberos::golden/ptt`; 4 instant-Critical overrides + 6 additive (T1003.001/006, T1558.001/002, T1550.003). |
| `rules/reconnaissance.py` | Multi-pattern recon: whoami / net user / ipconfig / netstat / tasklist / systeminfo / dir /s; Redis-backed cluster scoring (T1033, T1082, T1016, T1049, T1057, T1083, T1087.001, T1018). |
| `rules/rdp_login.py` | Successful RDP logon — Event 4624 LogonType=10 (T1021.001). |
| `rules/psexec_pattern.py` | LM-01 — TARGET side: parent `PSEXESVC.exe`. SOURCE side: `{psexec, psexec64, paexec}` with UNC / `/s` / `/h` modifiers (T1021.002, T1569.002). |
| `rules/archive_creation.py` | 7z / rar / `Compress-Archive` / makecab usage (T1560.001). |
| `rules/ingress_tool_transfer.py` | certutil `-urlcache`, bitsadmin `/transfer`, curl/wget, `Invoke-WebRequest` (T1105). |
| `rules/powershell_download_cradle.py` | EX-06 — 7 cradle patterns: IEX+WebClient, IEX+iwr, BITS Transfer, Reflection.Assembly.Load, Add-Type, base64 (T1059.001 / T1105). |
| `rules/dns_network_correlation.py` | Stateful — caches `(domain, resolved_ip)` from Sysmon Event 22 for 5 min; matches subsequent Event 3 IP connections back to domain IOCs (T1071.004). |
| `rules/shadow_copy_deletion.py` | vssadmin / wbadmin / wmic shadowcopy deletion (T1490); SADDs into ransomware precursor key. |
| `rules/mass_file_modification.py` | ≥ 50 FIM modifications in 60 s, Redis-backed sliding window with ransomware-extension boost (T1486); SADDs into ransomware precursor key. |
| `rules/ransomware_precursor.py` | IMPACT-01 — composite that fires when ≥ 2 of {shadow-copy delete, mass-FIM burst, event-log clear} happen on the same agent within 5 min (T1486). |
| `rules/service_stop.py` | sc / net stop targeting databases, backup, virtualisation (T1489). |
| `rules/ioc_match.py` | Generic IOC matcher across hash / IP / domain / URL event fields, including Sysmon Event 3 (network) and 22 (DNS) (T1071, T1027). |

#### Correlation engine — `app/detection/correlation/`

| File | Purpose |
|---|---|
| `engine.py` | Correlation pipeline runner — given a newly-created incident, iterates chain rules and assembles `AttackChain` records. |
| `registry.py` | Auto-discovery of chain rules under `correlation/rules/`. |
| `worker.py` | 30-second background task — sweeps recent incidents, dispatches to engine, persists results, dedupes per `(agent_id, chain_rule)` via Redis key. |
| `base.py` | Abstract `ChainRule` class + `ChainMatch` dataclass. |
| `rules/brute_force_success.py` | Brute force → successful logon / RDP within 10 min. |
| `rules/recon_lateral.py` | Reconnaissance cluster → RDP / PsExec within 15 min. |
| `rules/persistence_priv_esc.py` | Registry / Startup / IFEO persistence → token elevation / UAC bypass / group membership within 10 min. |
| `rules/c2_exfil.py` | Ingress / download cradle / domain-IOC match → archive creation within 20 min. |
| `rules/ransomware_kill_chain.py` | IMPACT-01 preceded by RDP login (T1021.001), brute force (T1110.001), or credential dump (T1003.001) within 1 h. |
| `rules/full_kill_chain.py` | Any 4-tactic chain on the same agent (Discovery + Execution + Persistence + Impact). |

#### Services — `app/services/`

| File | Purpose |
|---|---|
| `ingestion.py` | `ingest_event` (single) and `ingest_event_batch` (batched) — single-transaction insert + Redis enqueue. Handles tz-aware → tz-naive datetime conversion. Per-agent rate limit invoked here. |
| `incident_manager.py` | Grouping logic: 5-min window per (rule, agent), severity escalation, event linking, MITRE field setting. |
| `chain_manager.py` | Persists `AttackChain` + `AttackChainIncident` rows from correlation engine output; dedup logic. |
| `agent_monitor.py` | Background sweeper — marks agents `degraded` (>2 min) or `offline` (>5 min) based on `last_heartbeat`. |
| `ioc_service.py` | Redis-backed IOC cache with `load_cache`, `add_to_cache`, `remove_from_cache`, `match`, `record_hit`. |
| `ioc_feeds.py` | OSS feed ingester. URLhaus CSV + ThreatFox JSON parsers, bulk upsert with `ON CONFLICT DO UPDATE`. |
| `ioc_hunting.py` | Retroactive 30-day event scan when an IOC is added; creates `retroactive=true` incidents. |
| `ioc_expiry.py` | Hourly sweep that deactivates IOCs past `expires_at` and removes them from the cache. |
| `retention.py` | Daily 03:00 UTC sweep — purges events older than `retention_events_days`, audit logs older than `retention_audit_days`, completed commands older than `retention_completed_commands_days`. |
| `digest.py` | Daily 07:00 incident digest email to `digest_recipients`; opt-in immediate Critical-alert email (rate-limited 10/h). |
| `suppression.py` | False-positive allowlist evaluation — runs *before* `incident_manager.handle_detection_result()` and increments `suppression:{rule}:{value}:hits` on match. |
| `stix_export.py` | Pydantic v2 STIX 2.1 SDO models + converters for `incident → bundle`, `chain → bundle (incl. attack-pattern)`, `ioc → indicator`. |
| `openc2_translate.py` | FortiSec command → OpenC2 LS v1.0 message (`action`: contain, deny, restart, query). |

#### Security — `app/security/`

| File | Purpose |
|---|---|
| `startup_checks.py` | Refuses backend startup in `environment=production` if `jwt_secret_key` is the default sentinel, or if any seeded user still has the default plaintext password. |
| `rate_limit.py` | Per-agent Redis-backed rate limit: `INCR rl:{agent_id}:{minute}` with `EXPIRE 60`. Returns 429 on overflow. |

#### Queue — `app/queue/`

| File | Purpose |
|---|---|
| `redis_client.py` | Async Redis singleton (`get_redis`, `close_redis`). |
| `producer.py` | `enqueue_event(event_id, agent_id, payload)` — adds to `fortisec:events` stream. |

#### API — `app/api/v1/`

| File | Endpoints |
|---|---|
| `router.py` | Aggregates all sub-routers under `/api/v1`. |
| `auth.py` | `POST /auth/login`, refresh, logout. |
| `users.py` | `GET /users/`, `POST /users/`, `PATCH /users/{id}`, `POST /users/{id}/password` (analyst self-service + admin). |
| `agents.py` | `POST /agents/register` (anon, accepts `machine_id_hash` for Deep-Freeze dedup), `GET /agents/`, `GET /agents/{id}`, `POST /agents/heartbeat`, `GET /agents/{id}/timeline`. |
| `events.py` | `POST /events/ingest`, `POST /events/ingest/batch`, `GET /events/`, `GET /events/{id}/process-tree`. |
| `incidents.py` | `GET /incidents/`, `GET /incidents/{id}`, `PATCH /incidents/{id}/status`, `PATCH /incidents/{id}/assign`. |
| `chains.py` | `GET /chains/`, `GET /chains/{id}` — attack-chain listing + drill-down to constituent incidents. |
| `stats.py` | `GET /stats/summary`, `GET /stats/mitre-heatmap`. |
| `iocs.py` | `GET /iocs/`, `POST /iocs/`, `DELETE /iocs/{id}`, `POST /iocs/refresh-feeds`, `GET /iocs/stats`. |
| `commands.py` | `POST /agents/{id}/commands` (analyst), `GET /agents/{id}/commands` (analyst), `GET /commands/poll` (agent), `POST /commands/{id}/ack` (agent). |
| `suppressions.py` | `GET /suppressions/`, `POST /suppressions/`, `PATCH /suppressions/{id}`, `DELETE /suppressions/{id}` — false-positive allowlist CRUD (analyst/admin). |
| `export.py` | `GET /export/incidents` (STIX 2.1 bundle), `GET /export/incidents/{id}/stix`, `GET /export/chains` / `{id}/stix`, `GET /export/iocs?format=stix`, `GET /export/commands` (OpenC2 v1.0). |

#### Schemas — `app/api/schemas/`

Pydantic v2 request/response models for `auth`, `agents`, `events`, `incidents`, `iocs`, `commands`. Enforces validation at the API boundary and produces OpenAPI specs automatically.

#### Observability — `app/observability/`

| File | Purpose |
|---|---|
| `logging.py` | Structlog setup — JSON output, ISO timestamps. |
| `audit.py` | `record_audit(action, resource_type, resource_id, user_id, details)` — appends to `audit_logs` in the current transaction. |

#### Templates — `app/templates/`

| File | Page |
|---|---|
| `base.html` | Layout, sidebar include, JWT-aware fetch helper, polling utility. |
| `login.html` | Login form, calls `/api/v1/auth/login`, stores JWT in `localStorage` + cookie. |
| `dashboard.html` | KPI strip, 24-h timeline chart (Chart.js), recent incidents table. |
| `incidents.html` | Filterable incident table, MITRE-technique URL filter, includes `partials/incident_detail.html`. |
| `events.html` | Paginated raw event browser. |
| `agents.html` | Agent cards with status (Active/Degraded/Offline), heartbeat info, "Send Command" modal (admin). |
| `agent_timeline.html` | Per-agent chronological event timeline; incident-linked events highlighted; per-event response action buttons. |
| `mitre.html` | ATT&CK heat-map grid (tactic columns × technique cells, colour-graded by detection count). |
| `iocs.html` | IOC management — paginated, filterable, searchable, with feed-refresh button. |
| `chains.html` | Attack-chain index — chain name, agent, time range, severity, click-through to detail. |
| `chain_detail.html` | Chain detail — chronological list of linked incidents with click-through to incident detail. |
| `suppressions.html` | Suppression DB CRUD UI — rule, match field, operator, value, hit count, optional expiry. |
| `users.html` | User management (admin only) — list, role change, password reset. |
| `account.html` | Per-user self-service — change password, profile. |
| `forbidden.html` | 403 page for RBAC denials. |
| `partials/sidebar.html` | Navigation: Overview, Incidents, Events, Agents, ATT&CK Coverage, Chains, Threat Intel, Suppressions, Users (admin). |
| `partials/incident_detail.html` | Slide-out incident drill-down panel. Three tabs (Overview · Evidence · Timeline). MITRE badges, retroactive-hunt badge, contextual response actions, process-tree expansion with per-node kill links. |

### 11.2 Agent — `agent/`

| File | Purpose |
|---|---|
| `cmd/agent/main.go` | Entry point. Loads config, registers if needed, starts collectors, flush loop, heartbeat loop, command poller. Graceful shutdown on signal. |
| `internal/config/config.go` | YAML config loader with defaults and validation. `NeedsRegistration()` helper. |
| `internal/system/info.go` | Hostname / outbound IP / OS detection. |
| `internal/system/machine_guid_windows.go` | Reads `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` and computes `SHA-256(lowercase_hostname + machine_guid)` → `machine_id_hash` sent on registration so reimaged endpoints dedupe to the same agent record. |
| `internal/system/machine_guid_other.go` | Cross-platform stub (Linux/macOS build) returning empty hash. |
| `internal/auth/apikey.go` | Persists registered API key back to YAML config (mode 0600). |
| `internal/buffer/ring.go` | Thread-safe bounded ring buffer with overflow tracking. `Push`, `Drain(n)`, `Len`, `Dropped`. |
| `internal/buffer/ring_test.go` | Concurrency and overflow tests. |
| `internal/transport/https.go` | HTTPS client. `SendBatch` (events with retry), `Register`, `SendHeartbeat`, `PollCommands`, `AckCommand`. Loads `tls_ca_cert_path` (corporate CA), respects `tls_skip_verify`, calls captive-portal probe before each flush. |
| `internal/transport/captive_portal.go` | `DetectCaptivePortal()` — probes `http://www.msftncsi.com/ncsi.txt` for the literal `Microsoft NCSI`. On mismatch, agent skips the upcoming flush to avoid burning retries on a doomed TLS handshake. |
| `internal/collectors/eventlog.go` | Windows Event Log subscriber (via `wevtapi.dll`). XML render, field normalisation for Event IDs 4688 / 4625 / 4672 / 7045 / 4720 / 4732 / 1102 / 4624 + Sysmon channel `Microsoft-Windows-Sysmon/Operational`. Selectively keeps 4624 only with LogonType=10 (RDP). Integrates with process-tree cache. |
| `internal/collectors/sysmon_normalize.go` | Sysmon-XML field normaliser. Maps Sysmon-schema field names to FortiSec's canonical event fields for Event IDs 1, 3, 7, 8, 10, 11, 13, 22, 23. |
| `internal/collectors/fim.go` | File integrity monitor — recursive `filepath.Walk` baseline, polling-based change detection, SHA-256 hashing. |
| `internal/collectors/proctree.go` | Mutex-protected process-ancestry cache (10 K entries). `Record(info)` and `Ancestry(pid)` walk. |
| `internal/commands/commands.go` | Command poller goroutine. Handlers for `ping`, `kill_process`, `quarantine_file`. |
| `configs/agent.yaml` | Default agent configuration. Captured Event IDs: 4688, 4625, 4672, 7045, 4657, 4720, 4732, 1102, 4624 (RDP-only) + Sysmon 1/3/7/8/10/11/13/22/23. FIM paths, batch size, heartbeat interval, TLS/CA settings, captive-portal probe knobs. |

### 11.3 Tests — `backend/tests/`

| Directory | Coverage |
|---|---|
| `conftest.py` | Shared fixtures: `settings`, `detection_context` (AsyncMock for db + redis). |
| `test_detection/test_encoded_powershell.py` | Match cases, false positives, scoring. |
| `test_detection/test_brute_force.py` | Counter behaviour, severity escalation. |
| `test_detection/test_parent_child.py` | All chain types, encoded escalation. |
| `test_detection/test_token_elevation.py` | Dangerous privilege detection. |
| `test_detection/test_suspicious_service.py` | Image-path patterns. |
| `test_detection/test_registry_persistence.py` | Run keys, suspicious values. |
| `test_detection/test_amsi_bypass.py` | AMSI-bypass keyword patterns + scoring. |
| `test_detection/test_mimikatz_keywords.py` | Critical-override + additive scoring. |
| `test_detection/test_psexec_pattern.py` | TARGET (PSEXESVC parent) + SOURCE (UNC + flags) sides. |
| `test_detection/test_ransomware_precursor.py` | Composite gating on Redis precursor key. |
| `test_correlation/test_chain_rules.py` | All 6 chain rules — pattern matching + dedup. |
| `test_export/test_stix_export.py` | STIX 2.1 SDO validity for incident / chain / IOC. |
| `test_export/test_openc2_translate.py` | Command → OpenC2 v1.0 message shape. |
| `test_security/test_rate_limit.py` | Per-agent rate limit threshold + 429 path. |
| `test_security/test_metrics.py` | `/metrics` Prometheus-style exposition. |
| `test_security/test_digest.py` | Daily digest aggregation + Critical-alert rate limit. |
| `test_security/test_suppression.py` | Suppression match + hit-count increment. |
| `test_api/test_auth.py` | Password hashing, JWT round-trip, API-key generation/verification. |

**Total: 149 passing tests** across detection, correlation, API, export, and security surfaces.

### 11.4 Migrations — `backend/alembic/versions/`

| Revision | Purpose |
|---|---|
| `2026_04_06_0001_initial_schema.py` | All 7 base tables (agents, events, incidents, incident_events, users, audit_logs, commands). |
| `2026_04_23_0002_add_iocs_table.py` | Adds `iocs` table with composite unique index on `(ioc_type, value)`. |
| `2026_05_13_0003_add_attack_chains.py` | `attack_chains` + `attack_chain_incidents` tables for correlation engine output. |
| `2026_05_13_0004_add_machine_id_hash.py` | Adds `machine_id_hash` column on `agents` (String 64, unique, indexed) for Deep-Freeze / reimage deduplication. |
| `2026_05_13_0005_add_suppressions.py` | Adds `suppressions` table: rule_name, match_field, match_value, match_operator, created_by, reason, expires_at, hit_count. |

### 11.5 Demo automation — `demo/`

| File | Purpose |
|---|---|
| `trigger_attack_chain.ps1` | One-command kill-chain trigger. Runs **10 stages** (Discovery → Execution → Persistence → Privilege Escalation → Defence Evasion incl. AMSI bypass → Credential Access incl. Mimikatz keywords → Lateral Movement via PsExec → C2 incl. PowerShell download cradle → Collection → Impact incl. ransomware mass-FIM; final stage exercises behavioural patterns Defender misses — recon burst, slow brute force, deeply nested process tree, discovery→persistence pivot, mass-FIM in monitored paths). Produces real Windows Event Log + Sysmon entries that exercise ~50 MITRE techniques and assemble 3+ correlation chains. Self-cleans afterwards. Runnable as a non-admin user — destructive commands fail without admin but the spawn event still fires the rule. Idempotent / safe to re-run. |

### 11.6 Installer + packaging — `installer/`, `scripts/`, `fortisec-stage/`, `dist/`

| File | Purpose |
|---|---|
| `installer/install-fortisec.ps1` | Manual Windows endpoint installer. Pre-flight checks, Sysmon install + config load, audit-policy enable, time sync, agent binary deploy, NSSM service install, Phase-6 hardening (auto-restart, binary ACL, watchdog scheduled task), service start, install transcript to `C:\ProgramData\FortiSec\install.log`. |
| `installer/bootstrap-fortisec.ps1` | One-command bootstrap for distribution-scale deployment. Downloads `fortisec-stage.zip` from `-StageZipUrl`, verifies `-ExpectedSha256`, extracts to `C:\ProgramData\FortiSecDeploy\`, runs `install-fortisec.ps1` with the correct flags. `-CorporateCAPath`, `-SkipSysmon`, `-SkipHardening` pass through. |
| `installer/uninstall-fortisec.ps1` | Idempotent uninstaller. Resets service SDDL to default, stops service, removes watchdog scheduled task, deletes service registration, resets ACL inheritance, removes binary + config. `-KeepData` preserves the data directory; `-RemoveSysmon` also unloads Sysmon. |
| `fortisec-stage/` | Pre-built endpoint staging folder containing the 5 install artefacts (`fortisec-agent.exe`, `install-fortisec.ps1`, `Sysmon64.exe`, `sysmon-fortisec.xml`, `nssm.exe`). |
| `scripts/package-fortisec-stage.ps1` | Validates the staging folder contents, produces `dist/fortisec-stage.zip` + `dist/fortisec-stage.zip.sha256`. Re-run after rebuilding the agent. |
| `scripts/package-server-source.ps1` | Produces `dist/fortisec-v2-server-source.zip` — clean server-source archive with secrets (`.env`, `*.key`, `*.crt`, `corp-ca.pem`), venvs, caches, and build artefacts scrubbed. |
| `scripts/backup-fortisec.sh` | Nightly cron-driven `pg_dump | gpg -c` to `$BACKUP_DIR`, retention pruning, optional `rclone` off-host sync. Env file `/etc/fortisec-backup.env`. |
| `scripts/restore-fortisec.sh` | Restore-drill companion. Reads `$1` (encrypted dump path), decrypts with `$GPG_PASSPHRASE_FILE`, drops + recreates target DB, restores, times the operation. **Use on a scratch VPS only.** |
| `dist/fortisec-stage.zip` | Pre-packaged endpoint bundle for direct distribution. |
| `dist/fortisec-stage.zip.sha256` | SHA-256 checksum consumed by `bootstrap-fortisec.ps1 -ExpectedSha256`. |
| `dist/fortisec-v2-server-source.zip` | Pre-packaged backend source archive for VPS provisioning without git. |

---

## 12. Comparative Analysis with Existing Solutions

### 12.1 Commercial EDR comparison

| Feature | FortiSec v2 | CrowdStrike Falcon | SentinelOne Singularity | Microsoft Defender for Endpoint |
|---|---|---|---|---|
| Behavioural detection | ✓ (36 rules / ~50 techniques) | ✓ (1000s) | ✓ (1000s) | ✓ (1000s) |
| Multi-incident correlation | ✓ (6 chain rules) | ✓ | ✓ | ✓ |
| Threat-intel feeds | ✓ (free OSS) | ✓ (proprietary) | ✓ (proprietary) | ✓ (Microsoft) |
| Process-tree visualisation | ✓ | ✓ | ✓ | ✓ |
| MITRE ATT&CK mapping | ✓ | ✓ | ✓ | ✓ |
| Retroactive hunt on IOC add | ✓ | ✓ | ✓ | ✓ |
| Active response (kill/quarantine) | ✓ | ✓ | ✓ | ✓ |
| Network-connection telemetry | ✓ (Sysmon Event 3) | ✓ | ✓ | ✓ |
| DNS telemetry + correlation | ✓ (Sysmon Event 22 + DNS↔Network rule) | ✓ | ✓ | ✓ |
| SIEM/SOAR export (STIX 2.1 / OpenC2) | ✓ | ✓ | ✓ | ✓ |
| Kernel-mode tamper protection | ✗ | ✓ | ✓ | ✓ |
| Cloud-scale data lake | ✗ (Postgres) | ✓ | ✓ | ✓ |
| AI/ML detection models | ✗ | ✓ | ✓ | ✓ |
| Signed / commercial code | ✗ | ✓ | ✓ | ✓ |
| 24/7 managed SOC option | ✗ | ✓ (extra) | ✓ (extra) | ✓ (extra) |
| **Annual cost (1 endpoint)** | **0** | ~ ₹15,000–30,000 | ~ ₹15,000–25,000 | ~ ₹4,500 (P2) |
| Self-hosted | ✓ | ✗ | ✗ | ✗ |
| Source visibility | ✓ | ✗ | ✗ | ✗ |

### 12.2 Open-source EDR comparison

| Feature | FortiSec v2 | Wazuh | Velociraptor | OSSEC |
|---|---|---|---|---|
| Detection paradigm | Behavioural rules + IOC + retro-hunt | Rule decoders + Suricata integration | DFIR query engine (VQL) | Log analysis + integrity |
| MITRE coverage UI | Heat-map | Compliance views | Limited | None |
| Active response | Kill / quarantine | Agent commands | Hunt-driven | Limited |
| Threat-intel feed integration | URLhaus + ThreatFox built-in | Custom config | Manual | Manual |
| Setup complexity | One docker compose | Multi-day Elastic stack | CLI-driven, complex | Old tooling |
| Codebase size | ~ 7K LoC | 100K+ LoC | 100K+ LoC | 100K+ LoC |
| Educational readability | High | Medium | Low | Low |
| Process-tree ancestry | Agent-side, real-time | Backend reconstruction | Query-driven | None |

### 12.3 Where FortiSec v2 wins / loses

**Wins:**
- Order-of-magnitude smaller codebase than alternative open-source EDRs.
- Live threat-intel feed integration is built-in, not configuration-bolt-on.
- Retroactive hunting on every IOC creation is unusual at this scale.
- Sysmon-derived network + DNS + image-load telemetry with stateful DNS↔Network correlation.
- 6-rule correlation engine producing named multi-incident attack chains, including a Ransomware Kill Chain.
- STIX 2.1 + OpenC2 export shipped out of the box.
- One-command bootstrap installer with SHA-256 verification; idempotent uninstall; checksum-attested distribution zip.

**Loses:**
- No kernel-mode visibility beyond what Sysmon surfaces; no PPL/ELAM tamper protection.
- No machine-learning detection.
- No signed binary; self-signed cert + GPO push is the pilot mitigation.
- Commercial threat-intel breadth is out of reach on a free-feed budget.

---

## 13. SWOT Analysis

### Strengths

- Genuine architectural depth — async pipeline, plugin-based detection, JSONB-indexed analytics — at small scale.
- Live OSS threat-intel feeds working out of the box; tens of thousands of real IOCs available within minutes of deployment.
- Process-tree-aware detection, retroactive hunting, and contextual response actions are present.
- 149 passing unit tests covering detection rules, correlation chains, API auth, STIX 2.1 / OpenC2 export, per-agent rate limiting, suppression DB, daily digest aggregation, and `/metrics` exposition.
- Audit trail on every state-changing analyst action.

### Weaknesses

- No network-layer telemetry. IP and domain IOCs only fire on Event 4625 (failed logons), which is rare in normal use.
- Windows-only agent. Linux / macOS endpoints are out of scope.
- Single-tenant: no multi-org isolation, no RBAC scoping by agent group.
- No machine-learning models — detection is deterministic rule-based.
- Kernel events come via Windows Event Log only — no minifilter driver, no ETW provider integration.
- Manual-only IOC sources rely on free public feeds; quality is variable.

### Opportunities

- Add a Sysmon-style Go-native network collector → unlocks IP / domain / TLS / DNS detection and a dramatic MITRE-coverage expansion.
- STIX / TAXII protocol support would let the IOC subsystem ingest from any organisation's threat-intel platform.
- A correlation engine layered on top of single-event rules would catch attack chains (failed-then-successful logon, lateral movement).
- Extending the agent to Linux (auditd) and macOS (ESF) brings the project to platform-agnostic.
- AI-assisted incident triage (LLM-summarised event chains) is increasingly expected in modern EDRs.
- Educational packaging — labs, curricula, CTF integrations — has clear demand among university programs.

### Threats

- Commercial EDR vendors are commoditising features faster than a small project can match. Falcon Go and SentinelOne Solo target the SMB segment.
- Free Microsoft Defender for Endpoint (Plan 2) is bundled with Microsoft 365 E5 and is "good enough" for many small organisations.
- Public threat-intelligence feeds may rate-limit, change format, or shut down.
- Without active maintenance, Windows API changes (Event Log schemas, taskkill behaviour, UWP process model) erode reliability.

---

## 14. Key Performance Indicators (KPIs)

### 14.1 Latency

| Metric | Target | Measured |
|---|---|---|
| Event ingestion (agent → 202 response) | < 10 ms | ~ 7 ms median |
| Detection latency (event → incident) | < 1 s p95 | ~ 200–500 ms typical |
| IOC cache lookup (`SISMEMBER`) | < 1 ms | ~ 0.1–0.3 ms |
| Command execution (issued → executed) | < 15 s (10 s poll + 1–2 s exec) | ≤ 12 s |
| Heartbeat round-trip | < 200 ms | ~ 50 ms typical |

### 14.2 Throughput

| Metric | Target | Notes |
|---|---|---|
| Events / second sustained | ≥ 100 | Single-laptop, single backend worker |
| Batch size | 20 events / 10 s default | Configurable in agent YAML |
| Concurrent agents on one backend | ≥ 50 (untested past 10) | Linear scaling expected up to Postgres connection pool size |
| IOCs in cache | ≥ 50 K | Tested with ThreatFox + URLhaus pulls |

### 14.3 Reliability

| Metric | Target |
|---|---|
| Buffered events during 5-min outage | ≥ 5000 | Configurable ring-buffer capacity |
| Detection rule crash containment | One rule's exception does not stop others | Try/except wrapping in engine |
| Exactly-once detection | Redis consumer group with `XACK` | No duplicate incidents from re-delivery |

### 14.4 Detection efficacy

| Metric | Description |
|---|---|
| Rule count | 36 behavioural + 1 IOC matcher + 6 correlation chain rules = **43 rule classes** |
| MITRE technique coverage | ~ **50 techniques across 11 tactics** (~ 40 % Enterprise matrix) |
| Heat-map cells lit after demo run | ~ 50 |
| IOC corpus | 10K+ active IOCs after first feed pull |
| Retroactive hunt window | 30 days |
| Demo kill-chain execution time | ~ 90 seconds, ~ 30+ incidents + 3+ correlation chains produced |
| Test count | **149 passing tests** across detection, correlation, API, export, and security |
| False-positive lifecycle | Suppression DB with hostname/user/process/regex matching (Phase 17) |

### 14.5 Operational

| Metric | Target |
|---|---|
| Agent CPU usage (idle) | < 1 % |
| Agent RAM usage | < 50 MB |
| Backend RAM (full stack, 1 agent) | < 1.5 GB |
| Time-to-deploy from clean clone | < 10 min on a 16 GB laptop |

---

## 15. Feasibility Analysis

### 15.1 Technical feasibility — **Confirmed.**

Every architectural decision has been demonstrated to work on the target hardware (16 GB Windows laptop):
- PostgreSQL 16 + Redis 7 + FastAPI co-resident in Docker run comfortably.
- Go agent compiles to a single ~10 MB Windows binary with no runtime dependencies.
- Async ingestion pipeline sustains the project's stated throughput target without back-pressure.
- All 36 detection rules, the IOC matcher, and the 6 correlation chain rules operate under the async event-loop model.
- Two-laptop end-to-end validation (backend + agent on separate physical Windows machines, different subnets) is documented in [SETUP_AND_OPERATIONS.md](../SETUP_AND_OPERATIONS.md) §3–§5.

### 15.2 Operational feasibility — **Confirmed for single-analyst SOC.**

A single developer / analyst can:
- Bring up the stack with `docker compose up`.
- Register an agent with one CLI invocation.
- Investigate an incident via the dashboard's three-tab panel without leaving the browser.
- Issue response actions in two clicks.

The project is **not** operationally feasible for:
- Multi-tenant deployments (requires isolation work).
- 24×7 SOC integration (requires SIEM connectors, paging integrations, ITSM ticket creation).
- Compliance-regulated environments (requires SOC 2 / ISO 27001 evidence trails).

### 15.3 Schedule feasibility — **Delivered, including post-12 stretch.**

Original 12-week plan was completed in line with the demo-ready state milestones (week 4, week 7, week 12). The post-12 stretch programme — `_lib/` refactor, Sysmon integration, advanced rule pack, correlation engine, STIX/OpenC2 export, endpoint hardening, backend hardening, two-laptop validation, packaging + distribution toolchain — has also been delivered (see §18 Phase 11–18 plus the post-Phase-18 packaging work).

### 15.4 Legal / compliance feasibility

- All third-party feeds (URLhaus, ThreatFox) are explicitly free for non-commercial use under abuse.ch's terms.
- All Python and Go dependencies are MIT / Apache 2.0 / BSD-licensed.
- No PII is collected by design — only OS-level telemetry (process names, command lines, file paths, hashes, network/DNS metadata).
- A pilot-edition privacy notice template ([docs/privacy-notice.md](../privacy-notice.md)) is included, with explicit "what is collected / what is NOT" lists, retention windows aligned to the backend's `services/retention.py` defaults, an opt-out path, and signature blocks for pilot owner / faculty sponsor / IT designate / ethics committee.

---

## 16. Financial Viability

### 16.1 Development cost (notional)

| Item | Cost |
|---|---|
| Developer time (12 weeks part-time, single dev) | Sunk |
| Hardware (existing 16 GB Windows laptop) | 0 |
| Software licences | 0 |
| Threat-intel feeds | 0 |
| Cloud / hosting (development) | 0 |
| **Total cash outlay** | **0** |

### 16.2 Operational cost (production deployment)

For a small organisation deploying FortiSec v2 to 50 endpoints:

| Item | Annual cost (estimate) |
|---|---|
| VPS for backend (4 vCPU / 8 GB / 100 GB SSD, e.g. Hetzner / DigitalOcean) | ₹4,500–9,000 |
| Domain + TLS certificate (Let's Encrypt is free) | ₹800–1,200 |
| Backup storage (S3-compatible, ~50 GB) | ₹600–1,200 |
| Optional managed Postgres | ₹15,000–24,000 |
| Optional commercial threat-intel | ₹400,000+ |
| **Bare minimum total** | **≈ ₹6,000 / year for 50 endpoints** |

Compare:
- CrowdStrike Falcon Pro: ~ ₹15,000–18,000 per endpoint per year × 50 = ~ ₹7.5–9 lakh / year.
- Microsoft Defender for Endpoint Plan 2 (bundled in M365 E5): ~ ₹4,500 / user / year × 50 = ~ ₹2.25 lakh / year.

FortiSec v2 self-hosted is **two to three orders of magnitude cheaper** than commercial EDR for the same endpoint count, at the cost of feature breadth, vendor support, and threat-intel depth.

### 16.3 Monetisation paths (hypothetical)

| Model | Description | Viability |
|---|---|---|
| Pure OSS | MIT-licensed, free | Low direct revenue; high educational impact |
| Open-core | Free single-tenant + paid multi-tenant / managed | Plausible for SMB market |
| Educational SaaS | Hosted instance for cybersec training labs | Strong fit; clear demand |
| Consulting / integration | Paid deployments and SOC integrations | Service-revenue model |

### 16.4 ROI for adopters

For an organisation currently running antivirus only, FortiSec v2 raises behavioural-detection coverage from effectively zero to ~50 MITRE techniques across 11 kill-chain tactics, with multi-incident correlation, retroactive hunting, active-response capability, and SIEM/SOAR-grade STIX/OpenC2 export — at ≈ 0.7 % of CrowdStrike's per-endpoint cost. The break-even argument is that *one prevented breach* (avg. cost of a small-business breach: ₹40 lakh per IBM Cost of a Data Breach Report 2024) pays for the deployment for life.

---

## 17. Societal and Market Impact

### 17.1 Market context

The 2024 IBM Cost of a Data Breach Report puts the global average cost of a breach at ~ ₹40 crore per incident, with small businesses disproportionately affected because they cannot afford enterprise tooling. Verizon's DBIR confirms endpoint compromise as the dominant initial-access vector. Yet endpoint protection in the SMB segment remains dominated by signature-based antivirus, which is structurally incapable of detecting fileless and living-off-the-land attacks.

The Indian context is acute: India ranks among the top three globally targeted nations by cyber-attacks (CERT-In Annual Reports 2022, 2023). MSME sector breaches have a survival rate below 60 % within 12 months of compromise.

### 17.2 Societal impact

A truly free, self-hostable, source-visible EDR has three distinct societal benefits:

1. **Educational lift.** Cybersecurity students learn EDR architecture by reading working code, not vendor whitepapers. The 7 K LoC budget of FortiSec v2 is engineered to be human-readable end-to-end.
2. **Capability democratisation.** Educational institutions, NGOs, small clinics, regional government offices — the populations most likely to be ransomwared and least likely to recover — gain access to behavioural detection and response without licensing cost.
3. **Threat-intelligence literacy.** Surfacing live URLhaus / ThreatFox feeds in an analyst-readable UI raises baseline understanding of how threat intel actually works, beyond the vendor abstraction.

### 17.3 Market impact

FortiSec v2 occupies a specific niche:

- **Below** the commercial EDR price floor (₹4,500+ per endpoint per year).
- **Above** the open-source agent-only tier (osquery, Sysmon).
- **Adjacent** to research/DFIR tools (Velociraptor) but with continuous monitoring and response, not just hunt-on-demand.

The project does not attempt to compete with CrowdStrike or SentinelOne for enterprise SOC deals. It targets the long-tail of organisations and learners that the commercial market explicitly does not serve.

---

## 18. Implementation Process

### 18.1 Phased delivery roadmap

| Phase | Weeks | Deliverable | Status |
|---|---|---|---|
| Phase 0 — foundations | 1 | Config, DB models, auth, base API | Complete |
| Phase 1 — async pipeline | 2 | Redis stream, ingestion, detection worker, 3 rules refactored | Complete |
| Phase 2 — detection depth | 3 | 3 new rules, MITRE database, audit logging | Complete |
| Phase 3 — agent refactor | 4 | YAML config, ring buffer, TLS transport, collectors | Complete |
| **Demo-Ready State 1** | end of week 4 | Self-contained EDR | Complete |
| Phase 4 — investigation UX | 5 | Evidence tab, MITRE badges, agent timeline | Complete |
| Phase 5 — process trees | 6 | PID capture, ancestry cache, ancestry-aware rule | Complete |
| Phase 6 — heartbeat / asset mgmt | 7 | Heartbeat endpoint, agent monitor, status UI | Complete |
| **Demo-Ready State 2** | end of week 7 | Full investigation UX | Complete |
| Phase 7 — MITRE heat-map | 10 (re-ordered) | Coverage visualisation | Complete |
| Phase 8 — threat intel | 8 (re-ordered) | IOC DB, OSS feeds, retro hunt, expiry | Complete |
| Phase 9 — command + response | 11–12 | Command channel, kill/quarantine, contextual UI | Complete |
| Phase 10 — rule horizon expansion | post-12 | 22 new behavioural rules, 4 new event IDs (4720/4732/1102/4624 RDP-only), demo trigger script, MITRE coverage 5 → 10 tactics | Complete |
| **Demo-Ready State 3** | end of week 12 | Full EDR with active response | Complete |
| **Demo-Ready State 4** | post-12 | Broad-spectrum detection + one-command demo | Complete |
| Phase 11 — `_lib/` foundation | post-12 | Shared LOLBin frozensets, compiled regex library, scoring helpers, namespaced Redis keys; refactored 3 existing rules onto `_lib/` | Complete |
| Phase 12 — Sysmon integration | post-12 | Agent subscribes to `Microsoft-Windows-Sysmon/Operational`; field normalisers for Events 1/3/7/8/10/11/13/22/23; IOC matcher extended with network + DNS field handlers; SwiftOnSecurity-derived config XML; `docs/sysmon-setup.md` | Complete |
| Phase 13 — advanced rule pack | post-12 | 6 new rules (AMSI bypass, Mimikatz keywords, PsExec lateral, PowerShell download cradle, ransomware precursor composite, DNS↔network correlation); migrated 12 existing rules to `_lib/` + additive scoring | Complete |
| Phase 14 — correlation engine | post-12 | 6 chain rules, `AttackChain` + `AttackChainIncident` tables (migration 0003), 30 s correlation worker, `/chains` UI, sidebar link | Complete |
| Phase 15 — STIX 2.1 / OpenC2 export | post-12 | `stix_export.py` Pydantic SDO models, `openc2_translate.py` command serialiser, `/api/v1/export/*` router for incidents/chains/IOCs/commands | Complete |
| Phase 16 — endpoint hardening | post-12 | Captive-portal probe, optional corporate-CA TLS bundle, deterministic machine-ID hashing (Deep-Freeze survival), NSSM-wrapped service, watchdog scheduled task, binary ACL, install.log post-mortem | Complete |
| Phase 17 — backend hardening | post-12 | JWT-secret startup check, default-password refusal, per-agent rate limit (`security/rate_limit.py`), event retention sweep (`services/retention.py`), daily digest email (`services/digest.py`), suppression DB (`services/suppression.py` + migration 0005) | Complete |
| Phase 18 — two-laptop validation | post-12 | End-to-end install on a separate physical endpoint validated; documented in `docs/SETUP_AND_OPERATIONS.md`. Installer hardened against PowerShell 5.1 BOM issue, native-exe quoting bugs, SCM 30 s timeout (NSSM), and stale-service SDDL lock-out (one-time `reg delete` cleanup path) | Complete |
| Phase 19 — packaging & distribution | post-12 | `installer/bootstrap-fortisec.ps1` (SHA-256-verified download + install), `installer/uninstall-fortisec.ps1` (idempotent removal), `scripts/package-fortisec-stage.ps1` (build `dist/fortisec-stage.zip` + `.sha256`), `scripts/package-server-source.ps1` (build secrets-scrubbed backend source zip), `scripts/backup-fortisec.sh` + `scripts/restore-fortisec.sh` (encrypted nightly `pg_dump` + restore-drill companion). Enables Group Policy / Intune / GitHub-release distribution without git on endpoints. Installer SDDL hardening removed as ineffective against the threat model it was meant to address; documented in Limitations §1. | Complete |
| **Demo-Ready State 5** | post-12 | Production-grade EDR pilot-deployable on managed Windows endpoints | Complete |

### 18.2 Sequencing principles

- **Bottom-up infrastructure** (config → DB → auth) before logic.
- **One end-to-end slice** before adding rule depth.
- **Demo-ready milestones** (states 1, 2, 3) at natural pause points.
- **Stretch goals deferred** (correlation engine, network collector) explicitly, not silently.

### 18.3 Verification approach

Each step has a verification gate before moving to the next:

1. Inspect database state with SQL queries.
2. Inspect Redis state with `redis-cli`.
3. Trigger detection with crafted PowerShell / file-system actions.
4. Confirm UI renders the resulting incidents correctly.
5. Run `pytest` for changed detection logic.

---

## 19. Limitations

Limitations that remained from prior versions but were **closed** in subsequent phases (no longer apply): network/DNS telemetry (closed by Sysmon integration in Phase 12), correlation engine (Phase 14), SIEM/SOAR interoperability (Phase 15 STIX/OpenC2 export), endpoint resiliency on captive portals and reimaging (Phase 16), backend rate-limiting / retention / false-positive suppression (Phase 17).

Remaining limitations:

1. **No kernel-mode tamper protection.** A *determined* admin on the endpoint can still bypass Phase 16's defences: take ownership of the service registry key → rewrite its ACL → stop the service. True tamper resistance requires a Windows minifilter driver (PPL / ELAM), which is out of scope. Casual stops, accidental kills, and non-admin attacks remain blocked by the watchdog + auto-restart + binary ACL stack.
2. **Windows-only agent.** Linux endpoints (auditd, eBPF) and macOS endpoints (ESF) are unsupported. Cross-platform expansion is straightforward but unscoped.
3. **No ML detection.** All rules are deterministic. Modern EDRs use both behavioural and ML — adding ML requires labelled training data and serving infrastructure outside this project's scope.
4. **No commercial threat-intel.** Free feeds (URLhaus, ThreatFox) are excellent but lower-fidelity than Mandiant, Recorded Future, or CrowdStrike Intel.
5. **Single-tenant.** Multi-org isolation is not implemented. The current model is one backend per organisation; multi-tenancy would require scoping every table query by org_id.
6. **No 24/7 paging integration.** Daily digest email is implemented; Slack/PagerDuty/ITSM webhooks are not. Critical incidents at 03:00 will sit in the dashboard until next morning unless an operator is watching.
7. **No formal false-positive benchmark.** Rule fidelity is manually validated and tuned through the Phase 7 baseline week; not benchmarked against a labelled dataset like MITRE Engenuity / Atomic Red Team's full corpus.
8. **No SOC 2 / ISO 27001 evidence trail.** Audit logs cover every analyst action but the broader compliance scaffolding (control mapping, evidence collection automation, attestation reports) is not implemented.
9. **Browser-only dashboard.** No mobile UI, no API-only thin client. The REST API + Jinja2 templates serve both human and programmatic consumers but the UX is desktop-first.
10. **Backup / restore runbook is operator-managed.** Event retention is automatic (`services/retention.py`); full Postgres / Redis backups, encryption-at-rest setup, and disaster-recovery rehearsal are documented as operator responsibilities but not automated.
11. **Code signing.** The agent binary ships unsigned. Defender SmartScreen warns on first execution; managed-endpoint Group Policy must either trust a self-signed cert or whitelist by hash. A commercial OV code-signing certificate (~ ₹15–25K/year) would close this; out of scope for the pilot.

---

## 20. Conclusion

FortiSec v2 demonstrates that the architectural and operational patterns of modern Endpoint Detection and Response — distributed agent telemetry, asynchronous detection pipelines, multi-incident correlation, IOC-based threat-intelligence enrichment, MITRE ATT&CK alignment, retroactive hunting, active response, and SIEM/SOAR interoperability — can be reproduced by a single developer on commodity hardware using only open-source components.

The project delivers a working closed-loop kill-chain (collect → detect → correlate → investigate → respond → export) at a scale and price point that commercial EDR vendors structurally cannot serve. It runs on a 16 GB laptop. It deploys with a single PowerShell installer (tested across two physical Windows laptops). It hydrates with thousands of real, current threat indicators within a minute of starting. Its **36-rule behavioural corpus + 6-rule correlation engine** covers **~50 MITRE techniques across 11 tactics** — roughly 40 % of the Enterprise matrix — and a 10-stage demo script lights up the entire heat-map (including patterns Defender cannot detect) in under 90 seconds. It contains **149 passing unit tests** across detection, correlation, API, security, and export surfaces. Its ~ 12 K-line codebase is readable in a working day.

Phase 16 and Phase 17 have closed the gap from "lab project" to "pilot-deployable EDR." The agent survives captive-portal Wi-Fi, TLS-intercepting proxies, and Deep-Freeze reimaging. The backend refuses to boot with a default JWT secret, throttles per-agent ingestion, prunes events on a retention schedule, emails daily incident digests, and lets analysts suppress known-good activity without code changes.

The remaining gaps to a commercial product are concrete and well-understood: kernel-mode tamper resistance, multi-tenancy, machine-learning models, commercial threat-intel licensing, 24×7 paging integration. None are architectural barriers. All are scope and budget concerns.

For learners and small-organisation defenders, FortiSec v2 changes the available choice from "expensive commercial EDR or signature-based antivirus" to "**free, behaviourally-rich, correlation-aware EDR with active response, live threat intelligence, and SIEM-grade interop** — deployable on real endpoints today." That is a meaningful step forward in the democratisation of endpoint defence.

---

## 21. Future Scope

### Near-term (1–3 months)

- **Endpoint MITRE coverage expansion** — fill the remaining gaps in Exfiltration (T1041, T1048), Collection (T1113 screen capture, T1056 input capture via legitimate ETW providers), and Initial Access (T1566.001 phishing-attachment correlation when telemetry from email gateways becomes available).
- **Allow-list / safe-list expansion of the suppression DB** — built-in process-signature heuristics for common corporate tooling (Symantec, Tanium, Splunk forwarder) so the tuning week is materially shorter for typical Indian college and SMB stacks.
- **Group Policy push manifest** — official `.admx` / `.adml` files plus a sample GPO that runs `bootstrap-fortisec.ps1` as a startup script with templated args.
- **Code signing pipeline** — bake `signtool` into a GitHub Actions release workflow; sign the agent + installer; document Group Policy publication of the cert.
- **Note: previously near-term items — network/DNS telemetry, Sysmon integration, correlation engine, STIX/OpenC2 export, captive-portal-resilient transport — are now shipped (Phases 12–17).**

### Medium-term (3–6 months)

- **Linux agent.** auditd + eBPF-based collector, sharing the existing ring buffer and transport layers.
- **macOS agent.** Endpoint Security Framework (ESF) collector.
- **STIX / TAXII feed support.** Ingest from any organisation's threat-intel platform, not just abuse.ch.
- **Multi-tenancy.** Org-scoped agents, users, incidents, IOCs.
- **Dashboard rewrite.** Migrate from Jinja2 to a modern SPA (React or HTMX) for richer interactivity.
- **Allow-list / safe-list.** Suppress known-good processes (corporate tools, signed binaries) to reduce false-positive noise.

### Long-term (6–12 months)

- **Machine-learning detection.** Anomaly models for process creation patterns, command-line entropy, beacon detection.
- **LLM-assisted incident triage.** Natural-language summaries of attack chains; analyst Q&A over evidence.
- **SOAR integration.** Playbooks for common incident types (ransomware, credential theft).
- **Mobile (iOS / Android) endpoint agents.**
- **MITRE D3FEND mapping** alongside ATT&CK for defender-side technique alignment.
- **Deception / honey-token integration.** Place fake credentials, files, and registry keys; alert on any access.
- **Kernel-mode tamper protection.** Windows minifilter driver to prevent service termination.

### Stretch / research-oriented

- **Federated threat intelligence.** Anonymised IOC sharing between FortiSec deployments.
- **Adversary emulation harness.** Atomic-Red-Team-style integrated test suite.
- **Compliance reporting.** Auto-generated SOC 2 / ISO 27001 / CIS-Controls evidence reports from the audit log.

---

## 22. References

### 22.1 Primary frameworks and standards

- MITRE Corporation. **MITRE ATT&CK® Framework**, v15.1 (2024). https://attack.mitre.org/
- National Institute of Standards and Technology. **NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide**. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf
- National Institute of Standards and Technology. **NIST SP 800-83 Rev. 1 — Guide to Malware Incident Prevention and Handling**. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-83r1.pdf
- National Institute of Standards and Technology. **NIST SP 800-92 — Guide to Computer Security Log Management**. https://csrc.nist.gov/pubs/sp/800/92/final
- Cybersecurity and Infrastructure Security Agency. **CISA Guidance on Endpoint Detection and Response**. https://www.cisa.gov/
- OWASP Foundation. **API Security Top 10 (2023)**. https://owasp.org/API-Security/editions/2023/en/0x00-introduction/

### 22.2 Threat-intelligence sources

- abuse.ch. **URLhaus Database**. https://urlhaus.abuse.ch/
- abuse.ch. **ThreatFox**. https://threatfox.abuse.ch/
- abuse.ch. **Malware Bazaar**. https://bazaar.abuse.ch/
- AlienVault OTX. **Open Threat Exchange**. https://otx.alienvault.com/
- MISP Project. **Malware Information Sharing Platform**. https://www.misp-project.org/

### 22.3 Industry and threat-landscape reports

- Verizon Business. **2024 Data Breach Investigations Report (DBIR)**. https://www.verizon.com/business/resources/reports/dbir/
- IBM Security. **Cost of a Data Breach Report 2024**. https://www.ibm.com/reports/data-breach
- ENISA. **Threat Landscape 2024**. https://www.enisa.europa.eu/topics/threat-risk-management/threats-and-trends
- Indian Computer Emergency Response Team (CERT-In). **Annual Reports 2022, 2023**. https://www.cert-in.org.in/
- Gartner. **Magic Quadrant for Endpoint Protection Platforms** (latest annual edition). https://www.gartner.com/

### 22.4 Microsoft Windows Security and APIs

- Microsoft. **Windows Event Log Reference**. https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log
- Microsoft. **Audit Process Creation (Event 4688)**. https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688
- Microsoft. **Audit Logon (Events 4624 / 4625)**. https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
- Microsoft Sysinternals. **Sysmon — System Monitor**. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft. **`taskkill` Command Reference**. https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/taskkill

### 22.5 Commercial EDR vendors (referenced for comparison)

- CrowdStrike. **Falcon Platform Documentation**. https://www.crowdstrike.com/products/
- SentinelOne. **Singularity Platform**. https://www.sentinelone.com/platform/
- Microsoft. **Defender for Endpoint Documentation**. https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/
- VMware Carbon Black. **EDR Documentation**. https://www.vmware.com/products/carbon-black-cloud.html

### 22.6 Open-source EDR / DFIR alternatives

- Wazuh Inc. **Wazuh — The Open Source Security Platform**. https://wazuh.com/
- Velocidex. **Velociraptor Digital Forensics & Incident Response**. https://docs.velociraptor.app/
- OSSEC Foundation. **OSSEC HIDS**. https://www.ossec.net/

### 22.7 Software documentation

- Tiangolo, S. **FastAPI Documentation**. https://fastapi.tiangolo.com/
- SQLAlchemy. **SQLAlchemy 2.0 Documentation**. https://docs.sqlalchemy.org/en/20/
- Redis Ltd. **Redis Streams Documentation**. https://redis.io/docs/data-types/streams/
- PostgreSQL Global Development Group. **PostgreSQL 16 Documentation — JSONB / GIN Indexes**. https://www.postgresql.org/docs/16/datatype-json.html
- The Go Authors. **`golang.org/x/sys/windows` Reference**. https://pkg.go.dev/golang.org/x/sys/windows
- Anthropic / Pydantic. **Pydantic v2 Documentation**. https://docs.pydantic.dev/latest/

### 22.8 Academic and analyst references

- Sharif, M., Lanzi, A., Giffin, J., & Lee, W. (2019). **"Behavioural Malware Detection: Approaches and Limitations."** *ACM Computing Surveys*.
- Vinayakumar, R., Alazab, M., Soman, K. P., et al. (2019). **"Robust Intelligent Malware Detection Using Deep Learning."** *IEEE Access*.
- Karantzas, G., & Patsakis, C. (2021). **"An Empirical Assessment of Endpoint Detection and Response Systems against Advanced Persistent Threats Attack Vectors."** *Journal of Cybersecurity and Privacy*.
- Bhardwaj, A. K., et al. (2021). **"Distributed Denial of Service Attacks: A Threat or Challenge."** *New Review of Information Networking*.

### 22.9 Project repositories referenced for design patterns

- The official FastAPI sample applications. https://github.com/tiangolo/full-stack-fastapi-template
- The official SQLAlchemy async ORM patterns. https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html
- The official Redis Streams consumer-group examples. https://redis.io/commands/xreadgroup/

---

## Appendix A — Build, Run, Verify

### A.1 Prerequisites

- Docker Desktop (Windows / Linux / macOS)
- Go 1.21+
- Python 3.11+
- 16 GB RAM, 20 GB free disk

### A.2 First-time setup

**Backend (laptop 1 / cloud VPS / on-campus server):**

```powershell
git clone <repo>
cd fortisec-v2
docker compose up -d postgres redis

cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
# IMPORTANT: --host 0.0.0.0 is required for any agent that isn't on localhost
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

**Endpoint agent (any Windows 10/11 machine) — manual:**

```powershell
# Copy the contents of fortisec-stage/ (or extract dist/fortisec-stage.zip)
# to a staging folder on the endpoint, then run elevated:
cd D:\fortisec-stage
.\install-fortisec.ps1 `
    -BackendUrl http://<backend-host>:8000 `
    -AgentBinary .\fortisec-agent.exe `
    -SysmonExe .\Sysmon64.exe `
    -SysmonConfig .\sysmon-fortisec.xml
```

**Endpoint agent — one-command bootstrap (recommended past 2–3 endpoints):**

```powershell
# Publish dist/fortisec-stage.zip + .sha256 to a URL the endpoint can reach,
# then on the endpoint, elevated:
powershell -ExecutionPolicy Bypass -File .\bootstrap-fortisec.ps1 `
    -BackendUrl https://edr.example.edu `
    -StageZipUrl https://edr.example.edu/downloads/fortisec-stage.zip `
    -ExpectedSha256 <hash-from-fortisec-stage.zip.sha256>
```

**Uninstall:** `powershell -ExecutionPolicy Bypass -File .\uninstall-fortisec.ps1` (`-KeepData` preserves logs; `-RemoveSysmon` also unloads Sysmon).

For full operations procedures (pause / resume / uninstall / backend-down behaviour / troubleshooting) see [SETUP_AND_OPERATIONS.md](../SETUP_AND_OPERATIONS.md).

### A.3 First login

Default seeded admin: `admin@fortisec.local` / `admin`. Change immediately on first login.

### A.4 Smoke test (single-incident path)

1. Visit `http://localhost:8000/login`, log in.
2. Visit `/agents` — your registered agent should appear with status **Active**.
3. Visit `/iocs` → click **Refresh Feeds** → wait ~ 60 s → counts populate.
4. Trigger an alert: `powershell -EncodedCommand "U3RhcnQtU2xlZXAgMzAw"` on the endpoint.
5. Within 30 s, an **Encoded PowerShell Execution** incident appears at `/incidents`.
6. Open it → Evidence tab → click **Process Tree** on the 4688 event → click the red **kill** link next to the PowerShell PID → confirm.
7. Within 10 s, the PowerShell window closes.

### A.5 Full kill-chain demo

For a complete end-to-end demo that lights up the MITRE heat-map and produces ~30+ incidents and 3+ correlation chains in ~90 s:

```powershell
cd "<project-root>"
powershell -ExecutionPolicy Bypass -File .\demo\trigger_attack_chain.ps1
```

The script runs **10 stages** (Discovery → Execution → Persistence → Privilege Escalation → Defence Evasion incl. AMSI bypass → Credential Access incl. Mimikatz keywords → Lateral Movement via PsExec → C2 incl. PowerShell download cradle → Collection → Impact incl. ransomware mass-FIM; final stage exercises behavioural patterns Defender misses). It waits for batches to flush and self-cleans (removes the `fortisec_demo_*` user, scheduled task, registry keys, startup-folder file, and demo working directory at the end). Run it as a normal user — admin-only commands inside the script fail safely; the *spawn event* still triggers detection.

After it completes, allow 30–60 s for the agent's flush loop to deliver the events, then visit:

- `/mitre` — the heat-map should now show colour-coded coverage across all 11 tactics
- `/incidents` — sorted by severity, multiple Critical incidents visible at the top
- `/chains` — Recon→Lateral, Ransomware Kill Chain, and Full Kill Chain typically materialise
- `/agents/<id>/timeline` — chronological view of the entire chain

The script is idempotent. Re-running gives a fresh wave of incidents.

---

## Appendix B — Glossary

| Term | Meaning |
|---|---|
| **EDR** | Endpoint Detection and Response — class of security product that monitors endpoints, detects threats, and enables active response. |
| **IOC** | Indicator of Compromise — a hash, IP, domain, or other observable known to be associated with malicious activity. |
| **MITRE ATT&CK** | Knowledge base of adversary tactics and techniques, organised into a kill-chain matrix. |
| **LOLBin** | Living-Off-the-Land Binary — legitimate OS-shipped tool (PowerShell, certutil, mshta) abused by attackers to evade detection. |
| **JSONB** | PostgreSQL's binary-encoded JSON column type, supporting indexed queries. |
| **GIN index** | Generalised Inverted Index — Postgres index type efficient for JSONB key/value containment queries. |
| **Consumer group** | Redis Streams construct that ensures exactly-once message delivery across multiple consumers. |
| **RBAC** | Role-Based Access Control. |
| **JWT** | JSON Web Token. |
| **FIM** | File Integrity Monitoring. |
| **SOC** | Security Operations Centre. |
| **SOAR** | Security Orchestration, Automation, and Response. |
| **STIX / TAXII** | Industry-standard formats / protocols for sharing threat intelligence. |
| **TLP** | Traffic Light Protocol — sharing-classification scheme (Red, Amber, Green, White). |
| **DBIR** | Verizon Data Breach Investigations Report. |
| **MSME** | Micro, Small and Medium Enterprises. |

---

*End of report.*
