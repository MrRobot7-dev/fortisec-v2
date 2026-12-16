# FortiSec EDR — Operator Runbook

Practical, do-this-then-that procedures for the pilot operator
(you). Companion document to [hardening-checklist.md](./hardening-checklist.md)
and [privacy-notice.md](./privacy-notice.md).

If you are about to do something irreversible (drop a database,
force-push, delete backups), read the relevant section here first.

---

## 1. Backend bring-up on a fresh VPS

Target: Ubuntu 22.04 LTS / Debian 12, 4 vCPU / 8 GB / 100 GB SSD,
public IPv4 + DNS A record pointing at the VPS.

```bash
# 1. baseline
apt update && apt -y upgrade
apt install -y docker.io docker-compose-plugin git ufw certbot \
               python3-certbot-nginx nginx rclone gnupg
ufw default deny incoming
ufw default allow outgoing
ufw allow from <YOUR_IP> to any port 22 proto tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable

# 2. clone + env
git clone <YOUR_REPO_URL> /opt/fortisec
cd /opt/fortisec/fortisec-v2
cp .env.example .env
chmod 600 .env

# 3. set production secrets (these MUST be set or the backend
#    refuses to start — see app/security/startup_checks.py)
python3 -c "import secrets; print('FORTISEC_JWT_SECRET_KEY=' + secrets.token_urlsafe(64))" >> .env
echo "FORTISEC_ENVIRONMENT=production"                              >> .env
echo "FORTISEC_DEBUG=false"                                          >> .env
# also: change every default user's password via the API after first boot.

# 4. bring up infra
docker compose up -d postgres redis
./venv/bin/alembic -c backend/alembic.ini upgrade head

# 5. TLS + reverse proxy
certbot --nginx -d edr.<your-domain>.in --redirect --agree-tos -m <you>@<domain>
# (nginx config snippet in docs/nginx.conf.example)

# 6. systemd unit for uvicorn — see docs/fortisec.service.example
systemctl enable --now fortisec

# 7. smoke test
curl -sf https://edr.<your-domain>.in/health | jq .
```

If `/health` returns `status: ok` with all components green, the
backend is live.

## 2. First-day hardening

Walk through [hardening-checklist.md](./hardening-checklist.md)
top-to-bottom. The startup security check (Phase 6) refuses to
start the backend in `production` while the JWT default sentinel
or any default user password is still present — so the first run
will surface anything you forgot.

## 3. Enrol an endpoint

You have two enrolment paths depending on whether the staging zip is
already published to a URL the endpoint can reach.

### 3.a One-command bootstrap (recommended past 2–3 endpoints)

If `fortisec-stage.zip` is hosted at e.g. a GitHub release URL or
`https://edr.<your-domain>.in/downloads/fortisec-stage.zip`, run from
an elevated PowerShell on the endpoint:

```powershell
powershell -ExecutionPolicy Bypass -File bootstrap-fortisec.ps1 `
    -BackendUrl https://edr.<your-domain>.in `
    -StageZipUrl https://edr.<your-domain>.in/downloads/fortisec-stage.zip `
    -ExpectedSha256 <hash-from-fortisec-stage.zip.sha256>
```

`bootstrap-fortisec.ps1` downloads to `C:\ProgramData\FortiSecDeploy\`,
verifies the SHA-256, extracts, and invokes `install-fortisec.ps1`.
`-CorporateCAPath`, `-SkipSysmon`, `-SkipHardening` pass through.

### 3.b Manual installer (small/dev fleets)

Copy the contents of your locally built `fortisec-stage/` (see README, or extract
the zip) to the endpoint, then from an elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File install-fortisec.ps1 `
    -BackendUrl https://edr.<your-domain>.in `
    -AgentBinary .\fortisec-agent.exe `
    -SysmonExe   .\Sysmon64.exe `
    -SysmonConfig .\sysmon-fortisec.xml
```

Add `-CorporateCAPath C:\path\to\corp-ca.pem` on networks that do
HTTPS interception (Zscaler / FortiGate / Cisco Umbrella).

### 3.c Build / refresh the staging zip

```powershell
# From the repo root, after a fresh `go build` of the agent:
powershell -ExecutionPolicy Bypass -File .\scripts\package-fortisec-stage.ps1
# Produces dist\fortisec-stage.zip and dist\fortisec-stage.zip.sha256
```

Publish both files to whatever endpoint-reachable URL you use. Endpoints
re-run `bootstrap-fortisec.ps1` with the new `-ExpectedSha256` for
an in-place upgrade — `install-fortisec.ps1` is idempotent and will
replace the existing service cleanly.

### 3.d Remove an endpoint

```powershell
powershell -ExecutionPolicy Bypass -File uninstall-fortisec.ps1
# Switches: -KeepData (preserve C:\ProgramData\FortiSec)
#           -RemoveSysmon (also unload Sysmon)
```

Verify within 60 s that:

- The agent's hostname appears on `/agents` with status `active`
- `last_heartbeat` advances on each refresh
- A `agent_state_change` event appears on `/events`

## 4. Tuning week

Goal: convert the false positives that normal student / dev /
admin activity will produce into durable suppressions before
expanding the pilot.

1. Set `FORTISEC_TUNING_MODE_ENABLED=true` in `.env` and restart.
   Every new incident is created with status `Tuning` instead of
   `Open`, and no Critical-alert emails are sent.
2. Deploy to 3 endpoints. Run normal workflows for 5 days.
3. Each morning, walk the `Tuning` list. For each incident:
   - If it's a real-looking detection, flip status to `Open` and
     leave the rule alone.
   - If it's clearly benign, click "Suppress" on the dashboard.
     The suppression UI is at `/suppressions` — pick the field
     (hostname/username/process_name/command_line/parent_process),
     pick `eq` or `contains`, paste the offending value, fill in
     a one-line reason ("admin runs whoami in startup script").
4. At the end of the week, set `FORTISEC_TUNING_MODE_ENABLED=false`
   and expand to the broader pilot.

Hit-count on suppressions is shown on the page — anything with
zero hits after a month is dead weight; remove it.

## 5. Backups

A nightly cron runs `scripts/backup-fortisec.sh`:

```cron
0 2 * * *  /opt/fortisec/scripts/backup-fortisec.sh >> /var/log/fortisec-backup.log 2>&1
```

The script does an encrypted `pg_dump` to `$BACKUP_DIR`, prunes
files older than `$RETENTION_DAYS`, and optionally `rclone`s a copy
off-host. Env vars live in `/etc/fortisec-backup.env`
(`chmod 600`, root-owned).

### 5.1 Restore drill (do this BEFORE pilot starts)

```bash
# on a SCRATCH VPS or VM only — this drops the target DB
sudo -u root bash scripts/restore-fortisec.sh \
    /var/backups/fortisec/fortisec-20260513T020000Z.sql.gpg
```

The restore script times itself and prints the elapsed seconds at
the end. Record this number in §5.2 below.

### 5.2 Restore drill log

| Date | Backup file | Restore target | Elapsed (s) | Notes |
|---|---|---|---|---|
| _yyyy-mm-dd_ | | | | |

If restore time > 30 minutes, simplify the data model or shorten
retention.

## 6. Daily operations

| When | Action |
|---|---|
| Morning (every day, ~10 min) | Skim `/dashboard`; clear or investigate every `Open` Critical/High |
| Morning (digest email arrives) | Review the digest before opening the dashboard — fastest signal |
| Weekly | Review `/suppressions` for hit-count drift; remove dead suppressions; re-tune noisy rules |
| Weekly | Verify `last_detection_worker_tick_ts` on `/health` is < 60 s; confirm `pg_dump` cron ran |
| Monthly | Restore drill on scratch VPS; record elapsed in §5.2 |
| Monthly | Rotate JWT secret + default-user passwords; force re-login |

## 7. Incident triage

```
Open       — fresh, no analyst eyes yet
Investigating — analyst owns this; in progress
Resolved   — analyst confirmed and closed
FalsePositive — analyst classified as benign; consider suppressing
Tuning     — auto-status during baseline week (see §4)
```

For Critical/High, capture in the incident `notes` field:

1. What you did to confirm (which event IDs you opened, which
   process you killed, which user you talked to).
2. Whether you issued a response command (kill, isolate).
3. Whether the user has been informed (privacy notice §9 is the
   contract here).

## 8. Common failures

### 8.1 Agents tab returns 500 / "column does not exist"

A migration was authored but never applied. Run:

```bash
cd /opt/fortisec/fortisec-v2/backend
./venv/bin/alembic upgrade head
```

If the DB was bootstrapped via `Base.metadata.create_all()` and is
missing `alembic_version`, stamp to the last revision whose tables
actually exist, then `upgrade head`:

```bash
./venv/bin/alembic stamp 0003     # match observed state
./venv/bin/alembic upgrade head
```

### 8.2 `/health` reports `detection_worker: stalled`

Check `/metrics` for `fortisec_events_processed_total` — if flat,
the worker is dead. Restart the backend service. Capture the last
30 minutes of logs before restarting; this is the smoking gun.

### 8.3 Endpoint shows offline but agent appears running

```powershell
Get-Service FortiSecAgent
Get-EventLog -LogName Application -Source FortiSecAgent -Newest 50
```

If the service is `Running` but no heartbeat reaches the backend,
suspect captive portal or TLS interception. Look in the agent log
for `Captive portal detected` — events will be buffering, not lost.

### 8.4 Tamper attempt suspected

The agent emits `agent_state_change` on every start/stop and the
backend marks agents `offline` 5 minutes after the last heartbeat.
If you see an agent flip to `offline` during business hours from
an endpoint that should be on:

1. Open `/events?event_type=agent_state_change&agent_id=<X>` —
   look for `stop`/`crash` close to the offline timestamp.
2. Check Windows Event Log for service-control events on the
   endpoint (Event 7036).
3. Reach out to the user before assuming hostile intent — power
   cuts and kernel panics look identical to tamper at the agent
   layer.

## 9. Wind-down at pilot end

1. Email all enrolled users: 7-day notice of uninstall.
2. Run [installer/uninstall-fortisec.ps1](../installer/uninstall-fortisec.ps1)
   on each endpoint (or push via Group Policy / Intune). Add `-KeepData`
   if you need the local install/agent logs after uninstall.
3. Export the final incident set and attack chains via the export router:
   - `GET /api/v1/export/incidents` (STIX 2.1 bundle)
   - `GET /api/v1/export/chains` (STIX 2.1 with attack-pattern SDOs)
   - `GET /api/v1/export/iocs` (STIX 2.1 indicator SDOs)
   - `GET /api/v1/export/commands` (OpenC2 v1.0 messages)
4. Snapshot the codebase with [scripts/package-server-source.ps1](../scripts/package-server-source.ps1)
   (produces `dist/fortisec-v2-server-source.zip` with secrets, venvs,
   and caches scrubbed) and archive it somewhere immutable.
5. Drop the database; delete backups from primary and off-host.
6. Sign the deletion attestation with the faculty sponsor.
