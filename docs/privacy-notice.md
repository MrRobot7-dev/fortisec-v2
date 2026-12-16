# FortiSec EDR — Privacy Notice (Pilot Edition)

**Effective date:** _fill in once signed off by faculty sponsor_
**Pilot owner:** _fill in_
**Faculty sponsor:** _fill in_

This notice describes what FortiSec EDR collects from endpoints
enrolled in the pilot, why, where the data lives, who can access it,
and how to opt out. It must be signed off by the project's faculty
sponsor (and any college ethics committee, where applicable) before
any endpoint outside the pilot owner's own machines is enrolled.

---

## 1. Scope of the pilot

Enrolment is **limited to college-managed lab/classroom machines.**
No BYOD / personal devices are enrolled. The pilot duration is fixed
in advance and the pilot is wound down (agents uninstalled, data
deleted) at the end of that window.

## 2. What is collected

FortiSec collects the security telemetry below, exclusively for the
purpose of detecting hostile or anomalous activity on the endpoint:

- Process creation events (Windows Event 4688 + Sysmon Event 1):
  process name, command line, parent process, user account.
- Failed and successful logon events (Event 4625, 4624).
- Network connection metadata via Sysmon Event 3: source/destination
  IP, port, protocol — **content (HTTP body, TLS payload) is NOT
  collected.**
- DNS query metadata via Sysmon Event 22: query name, response code.
- Image (DLL) loads via Sysmon Event 7.
- Registry value modifications in security-relevant keys.
- File create/delete events in monitored paths
  (`C:\Windows\System32\drivers\etc`, `C:\ProgramData`).
- Audit log clear events (Event 1102) and service installations
  (Event 7045).
- Endpoint metadata: hostname, IP address, OS version, agent
  version, a stable machine fingerprint hash (SHA-256 of hostname +
  BIOS UUID — see §5).

## 3. What is NOT collected

To set this in writing:

- **No keystrokes.**
- **No file contents** — only the fact that a file in a monitored
  path was created/modified/deleted, not its bytes.
- **No screenshots.**
- **No browser history.**
- **No webcam / microphone access.**
- **No HTTP / HTTPS request or response bodies.**
- **No clipboard data.**
- **No data from personal email / messaging applications beyond
  what the OS itself surfaces as a security event.**

## 4. Where data is stored

- Primary store: a college-internal or operator-controlled VPS
  hosted in _<region>_, running PostgreSQL.
- Hot cache: Redis on the same host.
- Backups: nightly `pg_dump` encrypted with GPG (AES-256 symmetric);
  one copy on the primary host, one off-host copy at
  _<off-host destination>_. Backup retention: 14 days unless noted
  otherwise.
- Logs: structured JSON written to the VPS, rotated daily, retained
  for _<n>_ days.

All network traffic between agents and backend is over HTTPS with
TLS certificates issued by Let's Encrypt (or the campus PKI, if
required). The pilot operator's laptop is **not** the production
backend.

## 5. Endpoint identity hash

To survive lab re-imaging (Deep Freeze / Faronics), the agent
reports a stable identifier on registration:

> `SHA-256(lowercase hostname + machine GUID from
> HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid)`

This is a **one-way hash** of identifiers the OS already exposes
locally. It is used solely to recognise a previously-enrolled
machine after a reimage so the dashboard does not accumulate one
"new" entry per reboot. It is not used to identify the user.

## 6. Who can access the data

Access is limited to:

- The pilot owner: _<name>_
- The faculty sponsor: _<name>_
- College IT designate: _<name, if applicable>_

Every access (login, incident view, configuration change) is
recorded in an immutable audit log (`audit_logs` table) that the
pilot owner cannot edit.

## 7. Retention

| Data | Retention | Why |
|---|---|---|
| Raw events | 30 days | Telemetry depth for forensic timelines |
| Incidents and attack chains | Through pilot end + 90 days | Analytical product, manual review |
| Audit logs | 90 days | Accountability |
| Completed response commands | 14 days | Operational only |
| Encrypted backups | 14 days on primary, _<n>_ days off-host | Disaster recovery |

At the end of the pilot, the entire database is dropped, backups
are deleted from primary and off-host locations, and a deletion
attestation is signed by the pilot owner + faculty sponsor.

## 8. Opt-out

Any user of an enrolled machine can request immediate uninstall by
contacting _<email>_. Uninstall is performed with
`installer/uninstall-fortisec.ps1` and removes:

- The Windows service and binary
- All local configuration and buffers
- All scheduled tasks created by the installer

Data already collected from that machine before opt-out remains in
the backend until the standard retention window expires. A user can
additionally request immediate deletion of their machine's records
by emailing the pilot owner — this is honoured within 7 days.

## 9. Incident response

If FortiSec detects an apparent real attack on a college endpoint:

1. The pilot owner is alerted (dashboard + email digest).
2. The faculty sponsor is informed within 24 hours.
3. College IT is informed within 48 hours.
4. No automated response is taken on personal/lab data without
   sponsor sign-off, with the single exception of automated agent
   self-protection (re-starting the agent service after tamper).

## 10. Limitations and risks disclosed

- **Determined administrator can disable the agent.** True tamper
  protection requires a kernel-mode driver, which is out of scope
  for the pilot.
- **24×7 monitoring is not provided.** Alerts outside working hours
  are reviewed the next morning.
- **No formal SOC.** The pilot owner is the sole analyst.
- **Network firewalls may make some subnets unreachable**; in such
  cases the affected endpoint will not report telemetry until it
  reaches a network that can reach the backend.

## 11. Sign-off

| Role | Name | Signature | Date |
|---|---|---|---|
| Pilot owner | | | |
| Faculty sponsor | | | |
| College IT designate | | | |
| Ethics committee (if applicable) | | | |
