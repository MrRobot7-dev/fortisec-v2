# FortiSec Hardening Checklist

Pre-pilot security and operational checklist. Walk through this list
end-to-end **before** rolling FortiSec out to college endpoints.

The platform fails-fast on the items marked **MUST** in
``environment="production"`` — the backend refuses to start until they
are fixed.

---

## 1. Backend (the crown jewel)

### 1.1 Secrets

- [ ] **MUST** — Generate a strong JWT signing key:
  ```bash
  python -c "import secrets; print(secrets.token_urlsafe(64))"
  ```
  Place it in `.env`:
  ```
  FORTISEC_JWT_SECRET_KEY=...64-char value...
  FORTISEC_ENVIRONMENT=production
  ```
  The startup check (`app/security/startup_checks.py`) refuses to start
  when the default sentinel is still present in production.

- [ ] **MUST** — Change every seeded default user password
  (`admin@fortisec.local`, `analyst@fortisec.local`,
  `viewer@fortisec.local`). The startup check verifies bcrypt against
  the seeded plaintext and refuses to start in production if any match.

- [ ] `.env` file permissions: `chmod 600 .env`. Owned by the systemd
  unit's run-as user only.

- [ ] Database password rotated from the dev default
  (`postgresql+asyncpg://fortisec:fortisec_dev@...`) to a strong random
  string.

### 1.2 Network exposure

- [ ] VPS firewall configured to allow only ports 443 (HTTPS public) and
  22 (SSH from your IP only):
  ```bash
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow from <your-ip> to any port 22 proto tcp
  ufw allow 443/tcp
  ufw enable
  ```

- [ ] Postgres bound to `127.0.0.1:5432` only — NOT `0.0.0.0:5432`.
  Verify with `ss -tlnp | grep 5432`.

- [ ] Redis bound to `127.0.0.1:6379` only. Verify with
  `ss -tlnp | grep 6379`.

- [ ] Nginx (or Caddy) reverse proxy in front of `uvicorn` terminates
  TLS via Let's Encrypt. HSTS header enabled. TLS 1.0 / 1.1 disabled.

### 1.3 Application

- [ ] `FORTISEC_PER_AGENT_EVENTS_PER_MINUTE_LIMIT=600` (default) or
  lower if a misbehaving endpoint should be throttled sooner.

- [ ] `FORTISEC_LOGIN_MAX_FAILURES=5` (default) — adjust only if your
  pilot includes a load test.

- [ ] Retention defaults reviewed (`retention_events_days=30`,
  `retention_audit_days=90`,
  `retention_completed_commands_days=14`). Change before first
  agent connects; rules change is invisible after data starts arriving.

- [ ] `/metrics` endpoint scraped by an external uptime monitor (e.g.
  Healthchecks.io). Page on `fortisec_detection_worker_last_tick_ts`
  not advancing.

---

## 2. Endpoint installer

### 2.1 Prerequisites verified by installer

- [ ] Windows 10 / 11 — refuses on other OS versions.
- [ ] Local Administrator (UAC consent obtained once).
- [ ] Sysmon installed and SwiftOnSecurity config loaded
  (`docs/sysmon-setup.md`).
- [ ] Audit Process Creation enabled:
  ```cmd
  auditpol /set /subcategory:"Process Creation" /success:enable
  ```
- [ ] Command-line inclusion in Event 4688:
  ```cmd
  reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
  ```
- [ ] Windows Time service running and synced:
  ```powershell
  w32tm /resync
  Get-Service W32Time | Select Status, StartType
  ```

### 2.2 Tamper-resistance layers

The installer applies these in order. Each layer raises the bar for a
casual stop attempt; a determined admin can still take ownership and
remove the agent, which is documented in the limitations section of
the project report.

| # | Layer | Command |
|---|---|---|
| 1 | Service auto-restart on failure | `sc.exe failure FortiSecAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000` |
| 2 | Watchdog scheduled task (every 5 min, runs as SYSTEM) | `schtasks /create /tn FortiSecWatchdog /sc minute /mo 5 /ru SYSTEM /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\FortiSec\watchdog.ps1"` |
| 3 | Binary file ACL (read-only to Administrators) | `icacls "C:\Program Files\FortiSec\fortisec-agent.exe" /inheritance:r /grant SYSTEM:F /grant Administrators:RX /grant Users:RX` |
| 4 | Self-tamper telemetry | Built in — agent emits `agent_state_change` event on every start/stop, plus heartbeat-gap detection on backend marks `offline` after 5 min |

> **Note on service-stop SDDL.** Earlier drafts applied
> `sc.exe sdset FortiSecAgent` to deny `SERVICE_STOP`/`SERVICE_DELETE` to
> the Administrators group. The current installer **no longer applies
> this layer** — on Windows, a local administrator can always reclaim
> their own service via the registry, and the only practical effect of a
> hardened SDDL is to lock out legitimate operators during reinstall and
> uninstall. Genuine kernel-mode tamper resistance requires a Windows
> minifilter driver (PPL / ELAM), which is out of scope. The watchdog +
> auto-restart + binary ACL layers above are the defences that actually
> matter against casual stop attempts.

### 2.3 Reimaging / Deep Freeze

- [ ] Confirm the agent reports its `machine_id_hash` on registration
  (see `agent/internal/system/info.go`).
- [ ] After a Deep-Freeze restore, the agent re-registers via
  `POST /api/v1/agents/register` with the same `machine_id_hash` and
  the backend returns `is_new=false`. Verify the dashboard shows the
  **same** agent UUID before and after reimage.
- [ ] **Better long-term fix when politically possible:** bake the
  pre-registered `agent.yaml` (with API key) into the lab baseline
  image *before* Deep Freeze captures it. No re-registration noise at
  all.

### 2.4 Wi-Fi / network

- [ ] If endpoint is on Wi-Fi with a captive portal: confirm
  `server.captive_portal_probe_enabled: true` in `agent.yaml`. The
  agent will defer sends until the user logs into the portal; events
  buffer in the ring buffer (5000 capacity ≈ 25 min idle activity).
- [ ] If the network has TLS-interception (Zscaler / FortiGate /
  Cisco Umbrella): obtain the proxy's root CA PEM and:
  ```yaml
  server:
    tls_ca_cert_path: "C:\\ProgramData\\FortiSec\\corp-ca.pem"
  ```

---

## 3. Operational readiness

- [ ] [scripts/backup-fortisec.sh](../scripts/backup-fortisec.sh) installed
  on the backend host (cron at 02:00) with `/etc/fortisec-backup.env`
  populated and `chmod 600`. The script does `pg_dump | gpg -c`,
  prunes by `RETENTION_DAYS`, and optionally `rclone`s off-host.
- [ ] Restore drill rehearsed on a scratch VPS using
  [scripts/restore-fortisec.sh](../scripts/restore-fortisec.sh) before
  pilot starts. Record the time-to-restore in
  [operator-runbook.md §5.2](./operator-runbook.md#52-restore-drill-log).
- [ ] Privacy notice signed off by faculty sponsor
  ([docs/privacy-notice.md](./privacy-notice.md)).
- [ ] Daily digest email recipient configured
  (`FORTISEC_DIGEST_*` env in `.env`, see `app/services/digest.py`).
- [ ] Operator runbook reviewed by faculty sponsor + you
  ([docs/operator-runbook.md](./operator-runbook.md)).
- [ ] Endpoint distribution path chosen: USB stage folder, SMB share,
  GitHub-release-hosted `fortisec-stage.zip`, or
  internal `https://<backend>/downloads/fortisec-stage.zip`.
  If hosting the zip, publish the `.sha256` alongside it so
  `bootstrap-fortisec.ps1 -ExpectedSha256` can verify on download.

---

## 4. Known residual risks (document, do not paper over)

1. **Determined admin can still remove the agent.** Section 2.2 raises
   the bar but does not block kernel-mode bypass (take ownership of
   the service registry key → rewrite SDDL → stop service → uninstall).
   True tamper protection requires a Windows minifilter driver,
   documented as future scope in the project report.

2. **No 24×7 SOC.** The pilot operator (you) checks the dashboard
   daily, plus the digest email goes out at 07:00. A 3 AM Critical
   alert sits in the dashboard until you wake up.

3. **No multi-tenancy.** A single FortiSec instance serves one
   organisation. Don't mix the college pilot with another deployment
   on the same backend.

4. **No kernel telemetry.** Process injection (T1055 family),
   image-load hijacking, and CreateRemoteThread are detectable only
   if Sysmon is installed (Phase 2 unlocks this) AND its config
   includes the relevant events. Without Sysmon, those tactics are
   blind spots.

5. **Captive portal handling is best-effort.** A captive portal that
   serves a valid `Microsoft NCSI` response while still blocking
   HTTPS to your backend would defeat the probe. Rare in practice
   (such a portal would have to actively impersonate Microsoft's
   captive-portal endpoint), but possible.
