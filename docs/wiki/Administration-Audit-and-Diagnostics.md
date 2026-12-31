# Administration, Audit and Diagnostics

The administration interface covers accounts, runtime diagnostics, the security audit log, host keys and backups. Sensitive actions also require recent reauthentication.

## Administrative responsibilities

Administrators can:

- create, enable, disable, and remove local accounts;
- assign or remove administrator privileges;
- inspect runtime and connection diagnostics;
- export security audit records and update retention settings;
- manage native backup and restore operations;
- review host-key state and security-relevant configuration;
- link or unlink supported external identities under the applicable safeguards.

Disabling or deleting a user revokes live activity, including realtime connections, SSH, pooled connections, and transfers. Deletion writes a verified copy of the account's rows to `DATA_DIR/go/deleted_users/<id>-<UTC>/`, which an operator removes when it is no longer needed; requests the account already sent may finish first and a running automation run is stopped and stores its outcome first (up to 30 seconds), and both are part of that copy; a failed deletion leaves the account locked.

## Administrator step-up

Sensitive Admin mutations require a fresh authorization bound to the current
server-side authentication session, exact action, exact target, and required
authentication assurance. Local administrators without MFA confirm their
password. MFA-enabled administrators use an enrolled Passkey or authenticator
app (TOTP). LDAP-managed administrators revalidate against LDAP.

Recent sufficient OIDC assurance can be reused. Otherwise WebSSH starts
provider reauthentication with `prompt=login`, `max_age=0`, and the configured
`acr_values`. The resulting opaque grant expires after at most five minutes,
works once, and is never stored in browser local/session storage. A grant for
one user or action cannot authorize another target or operation.

Administrator step-up confirms Admin actions only. Changes to an
administrator's own passkeys, TOTP, recovery codes and MFA use the account
step-up, which proves an OIDC session at the provider; account step-up in
turn never confirms an Admin action.

## Security audit log

Security-relevant actions are written to `DATA_DIR/logs/security_audit.log`. Rotation uses `AUDIT_LOG_MAX_BYTES` and `AUDIT_LOG_BACKUP_COUNT`; defaults are 10 MiB and five backups.

File operations and transfers, permission changes, SSH key changes (with the key name), Tailscale SSH decisions, authentication-banner decisions and backup actions carry the client address (`ip`, `ip_address` for banner decisions) as WebSSH determined it for the browser session; behind proxies listed in `TRUSTED_PROXIES` or `TRUSTED_PROXY_CIDRS` it is the forwarded address. Command-line backup verification and restore are recorded as `BACKUP_VERIFY_SUCCESS` and `BACKUP_RESTORE_SUCCESS`. An online restore finishes on the next start: that start records `RESTORE_SUCCEEDED`, or `RESTORE_FAILED` with `rollback_failed`, with the `operation_id` of the `RESTORE_STARTED` entry that names the administrator and the address.

Sign-ins and SSH connections write these entries:

| Event | Level | When | Fields |
|---|---|---|---|
| `LOGIN_SUCCESS`, `LOGIN_FAILED` | INFO | password sign-in | `user`, `ip`, `user_agent` |
| `AUTHENTICATION_SUCCESS` | INFO | a sign-in is complete, including a second factor, with any method | `user`, `primary_method`, `assurance`, `methods`, `ip_address`, `user_agent` |
| `RATE_LIMIT_EXCEEDED` | WARNING | a request refused by a rate limit; password and directory sign-in, registration and password change answer `429` | `endpoint`; `ip`, `user` or `dn` when known |
| `SSH_SESSION_OPENED` | INFO | a terminal session is connected | `user`, `user_id`, `ip_address`, `session_id`, `host`, `port`, `ssh_user`, `route`, `jump_host` (via a jump host), `auth`, `key_id`, `tmux_session`, `tmux_reattach`, `guest` (the VMID of a container opened through its Proxmox host, or `container` with the name of a Docker container), `kex`; for a [shared host](Shared-Hosts) `shared_by` and `share_id` |
| `SSH_SESSION_CLOSED` | INFO | a terminal session ends | `user`, `user_id`, `ip_address`, `session_id`, `host`, `port`, `ssh_user`, `guest` or `container`, `reason`, `duration_seconds` |
| `SSH_CONNECT_FAILED` | WARNING | a terminal connection attempt fails | `user`, `user_id`, `ip_address`, `host`, `port`, `ssh_user`, `route`, `jump_host` (via a jump host), `guest` or `container`, `error` (the error code); for a [shared host](Shared-Hosts) `shared_by` and `share_id` |
| `SSH_KEY_SETUP` | INFO | a saved host was [switched to a key](SSH-Connections-and-Host-Keys#switch-a-host-from-password-to-key), or WebSSH created the key for adding it by hand (`result` is `switched` or `manual`) | `user`, `user_id`, `ip_address`, `profile_id`, `host`, `port`, `ssh_user`, `key_id`, `result` |
| `SSH_KEY_SETUP_FAILED` | WARNING | the switch failed or was cancelled | as above without `result`; `error` (the error code), `key_left_on_host` (the added line is still in `authorized_keys`) |
| `SSH_HOST_KEY_TRUSTED` | INFO | a user confirmed an unknown host key and it was saved | `user_id`, `host`, `port`, `hop`, `key_type`, `fingerprint` |
| `SSH_HOST_KEY_MISMATCH` | WARNING | a host presented a key other than the saved one; the connection was refused | as above, plus `pinned` (the saved keys as `type fingerprint`, comma-separated) |
| `SSH_HOST_KEY_REVOKED_PRESENTED` | WARNING | a host presented a revoked key; the connection was refused | as `SSH_HOST_KEY_TRUSTED` |
| `HOST_SHARED` | INFO | an account shared a saved host | `user`, `user_id`, `ip_address`, `share_id`, `recipient`, `recipient_id`, `host`, `port`, `ssh_user`, `days` (0 for no end) |
| `HOST_SHARE_ENDED` | INFO | the owner, the recipient or an administrator ended a share | `user`, `user_id`, `ip_address`, `share_id`, `owner_id`, `recipient_id` |
| `SERVICE_MAP_REQUESTED` | INFO | an account read a connected server for the X-ray view | `user`, `session_id`, `host`, `port`, `ssh_user` |
| `SERVICE_MAP_RESULT` | INFO | that reading ended | `user`, `session_id`, `outcome`; `sources` with the state of each source, when it completed |
| `PASSWORD_RESET_CLI` | INFO | `webssh reset-password` set a new password | `user`; `host_shares_ended`, when the account shared hosts |

Host-key entries cover terminal, SFTP and automation connections; `hop` is
`target` or `jump_host`.

Audit records are intended for investigation and accountability. They do not contain passwords, authentication tokens, private-key material, or file contents. Protect the log directory because event metadata can still reveal usernames, hosts, IP addresses, and administrative activity.

### Seal

Next to the log, `DATA_DIR/logs/security_audit.seal` holds one short entry per
line: a checksum of the line and of the entry before it, made with a key
derived from `SECRET_KEY`. The log itself keeps its format. `webssh audit
verify` compares the two and changes nothing, so it also runs beside the
server:

```bash
docker compose exec webssh /app/webssh audit verify
```

```text
Audit log: 1842 lines, 1710 sealed since 2026-12-27T08:14:02.118420Z, 132 before that, which cannot be checked.
The sealed lines are unchanged.
```

Exit status 1 and a finding with its place mean that a sealed line was
changed or, unless it was among the oldest, removed, that lines were
reordered, or that a line without an entry was added. The check reads the log
and its numbered files; copies with another ending are not part of it. Lines
from before the upgrade are counted but cannot be checked.
While the log has lines and none of them is sealed, the command says so and
also exits with 1; that is the state after the upgrade and after
`rotate-secret-key` until the first event.

What the seal shows and what it cannot:

- It needs `SECRET_KEY` to make an entry. It therefore says something about
  everyone who can write the log directory without knowing the secret: other
  software on the volume, a copy that came back from somewhere else, an account
  that reached the directory through a file source. If the secret lies in
  `DATA_DIR/secret_key`, whoever reads the data directory has it; set
  `SECRET_KEY` in the environment to keep the two apart.
- Removing the newest lines together with their entries, or putting back older
  copies of both files, leaves a log that fits its seal. Forward the log to a
  second system if that matters.
- Whoever removes, empties or replaces the seal file turns every line written
  until then into a line from before the seal. Once the next line is sealed,
  only the number of lines that cannot be checked shows it, or the time after
  `sealed since` on a log that has not rotated since the upgrade.
- Lines before the oldest sealed one are not checked at all. Whoever can write
  the log directory can add, change or move lines there, or remove the oldest
  lines with their entries. A new installation has no such lines, and their
  number grows only when the secret changes, a backup is restored or somebody
  tampers.
- The oldest lines leave with the rotation of the log, and their entries with
  them. If entries are left whose lines are gone, the command says how many,
  and that is no finding: fewer rotated files or a rotation by an older
  release cause it. On a log that never rotated it means that somebody removed
  the oldest lines.
- Entries belong to `SECRET_KEY` and the keyring of the installation. Lines
  sealed with others cannot be checked. After
  `rotate-secret-key` the older lines count as from before the seal. After a
  restore of an archive from another host they do too. After a restore that
  brings an earlier state of the secret back, the lines written in between
  stay a finding until they rotate out, because whoever rewrites lines and
  invents entries for them leaves the same picture. If the secret never
  changed and nothing was restored, the message about entries of another secret
  alone means that somebody wrote to the seal.
- Lines an older release writes after a downgrade have no entry and are
  reported as findings once the newer release runs again.
- A line whose entry could not be written, because the server was stopped hard
  at that moment, the disk was full or the seal file could not be locked, is
  reported as a line without an entry. After a power failure the newest entry
  can also be on the disk without its line, which is then reported as missing.
- A seal file that WebSSH cannot open or lock does not stop the start or the
  log. The start logs a warning with the cause, and the lines written until it
  is fixed have no entry. If it fails later, standard output shows
  `AUDIT_LOG_SEAL_FAILED` once. A seal file that belongs to `root` after a command
  ran with `sudo` is the usual cause; give it the owner of the log.

### Policy reports

Every page carries a Content Security Policy and, in report-only mode, a
Trusted Types policy. When the browser of a signed-in user refuses something
under the first or notices a place that bypasses the second, the page reports
it and WebSSH writes:

| Event | Level | When | Fields |
|---|---|---|---|
| `CSP_VIOLATION` | WARNING | a page loaded or did something its policy does not allow | `user`, `user_id`, `ip`, `mode` (`enforce`: the browser blocked it; `report`: it was only noticed), `directive`, `blocked`, `source`, `line`, `page` |

An entry means that a page tried something WebSSH does not do by itself: an
injected script, a proxy or a browser extension that rewrites pages, or a
defect in WebSSH. Entries with `mode=report` are worth an issue, since they
would become errors once the policy is enforced. Requests of browser extensions
are left out, a page sends each cause once and at most five, and an account
can add ten entries an hour. Addresses are recorded without their query. The
server refuses reports without a signed-in user, so nobody without an account
can fill the log; that includes the page for an unknown address.

## Security check

**Instance status** has a read-only **Security check** card. It states how the
page reached WebSSH (HTTPS or plain HTTP, as the browser saw it, so a TLS proxy
with `TRUSTED_PROXIES=0` still counts as HTTPS), whether sign-in cookies are
HTTPS-only, whether `ALLOWED_HOSTS` is set, how forwarded client addresses are
trusted (not at all, only from `TRUSTED_PROXY_CIDRS`, or from any sender),
whether registration is open, how many administrators sign in without a second
factor, whether SSH to internal addresses is blocked, and the profile and
version. Lines that may need action carry a warning mark; each links to the page
that explains it. The card shows states only, never host names, networks or
paths, and WebSSH sends nothing anywhere to build it. The production overlay
passes `TRUSTED_PROXY_CIDRS` and `ALLOWED_HOSTS` from the environment.

## Audit export

The administrator export endpoint applies server-side filtering and scans at most 50,000 records per request. If a result is incomplete, WebSSH marks it as truncated in metadata and response headers. Narrow the time range or filters instead of assuming a truncated export is complete.

Retention updates are authenticated administrator operations and are themselves auditable. Rotation and retention protect local disk capacity; forward logs to an external system if the threat model requires tamper-resistant or longer-term retention.

## Live diagnostics

### Instance status

Administrators can open **Settings Center > Instance status** to inspect a
snapshot of this WebSSH process and open its management controls. A single
**Refresh** updates both the overview and the selected list.
The page does not poll in the background. It leads with active SSH sessions,
users with sessions, tmux usage, and pending/running/cancelling HTTP file
transfers. The session list identifies the WebSSH account, SSH target, connection
time and tmux usage. **Details** reveals the connection reference and the effect
of disconnecting. The list remains available when the terminal tab navigates to Settings. Counts come from the current SSH runtime, not historical
database rows. Detached tmux sessions with no active WebSSH SSH connection are
not included.

**Technical details** contains browser socket occupancy and
limits, capacity rejection counters, and running/queued background jobs.
Opening Settings in the terminal's browser tab closes its browser socket while
preserving SSH sessions; a zero browser count does not mean zero SSH sessions. Notices identify maintenance,
shutdown, a full socket registry, or waiting background work.

Background counts include long-running maintenance tasks. A job with a
cancellation request still counts as running or waiting until it finishes.
Capacity rejection counters count reservation attempts, not unique
users, and reset when the process restarts; authentication and network failures
are not included. Snapshot sections are individually locked, not one atomic
transaction across all managers.

`GET /admin/api/operations` requires the enabled admin panel and an authenticated
administrator. Responses use `Cache-Control: no-store` and contain aggregate
counts only, without session identifiers, hosts, paths, tokens, or task names.
A failed refresh clears the displayed counts and offers a retry. Existing
`/health` and `/ready` contracts are unchanged.

### Runtime controls

**Disconnect SSH** closes only the selected SSH connection and its SFTP access.
The confirmation identifies the account and SSH target. Remote tmux sessions are
preserved for reconnection; ordinary shell processes may stop and transfers using
that connection may fail. The owning user's connected browsers receive the
normal disconnect notification. This action does not revoke access or prevent
reconnection. It does not terminate remote tmux sessions.

**Manage connections** lists authenticated browser connections by account,
connection reference and creation time. **Disconnect browser** targets exactly
that connection. It cleans up socket-owned transfers and temporary file sources;
persistent SSH/tmux sessions remain. It does not revoke the login or prevent the
user from connecting again. Use account locking when access must be revoked.
Transport reservations that have not completed authentication are included in the
aggregate occupancy, but are not actionable browser entries.

**File transfers** lists pending, running and cancelling HTTP transfers with
account, reference, direction and age. **Cancel transfer** uses the normal
cooperative cancellation path: pending transfers finish immediately, while a
running transfer remains **Cancelling** until its request releases its resources.
Cancellation does not roll back bytes already written to the destination.

All three actions require confirmation and recent, action- and target-bound
reauthentication, enforce CSRF protection, and record their outcome in the audit
log. After an uncertain response, refresh and check the current state before
retrying. An expired or completed target cannot affect a different connection or
transfer or SSH session.

**View tasks** shows task categories, state and age. System tasks cannot be stopped
from this list; use the existing backup controls for backup operations. Capacity
settings are shown with configuration guidance and require a controlled restart.
Run one WebSSH process per data directory. The `http_reserve` field of the
response is always 0; the server has no HTTP thread pool.

`GET /admin/api/operations/details` requires the same administrator access as the
aggregate endpoint. Each list returns at most 200 entries and reports its total.
It exposes account names, references, and the SSH user/host/port for session
entries. It does not expose terminal output, raw session/socket IDs, transfer
tokens, file paths or arbitrary task names. Detail responses are not
cached. Refresh is manual; a failed detail refresh removes stale action rows.

### Session diagnostics

Diagnostics uses compact metric tiles and a shared resource chart for CPU, memory, normalized load and root filesystem usage. The disk trend remains available even when other measurements are missing. Expand the findings row for interpretation or the network row for throughput history. Processes, systemd services and Docker containers have separate keyboard-accessible tabs; existing filters and copy-command actions remain available. Additional server facts are collapsed below the selected view.

Open **Workspaces > Diagnostics** for measurements from the selected SSH host.
CPU measures time used between two samples. Memory shows usage based on
`MemAvailable`, along with available capacity. Disk values describe the root
filesystem only. Normalized load is the one-minute Linux load average divided
by CPU count; it includes runnable and uninterruptible tasks and can exceed
100%. The raw 1/5/15-minute averages are shown alongside it.

The interpretation panel uses explicit guide thresholds: 90% for CPU, memory
and root disk, and one task per CPU for load. These trigger investigation hints,
not a health verdict or an automatic action. Missing or stale telemetry is
identified rather than interpreted as healthy. Failed-service hints refer to
the separately refreshed service inventory.

Charts retain up to 150 samples, show their observed duration and value scale,
and use sample receipt times for spacing. Gaps longer than 12 seconds break the
line. Load peaks remain visible above 100%. Measurement receipt time and remote
inventory timestamp are displayed separately.

Network rates sum non-loopback interfaces and may count traffic again across
bridges or virtual interfaces. Missing or invalid counters are not zero readings.
After a missing counter sample, the first valid sample establishes a new baseline;
a rate appears only after the next valid sample. Process CPU values come from `ps` lifetime
averages, not the current sampling interval; compare them with the live CPU
trend. Inventory commands remain explicit clipboard actions. No extra remote
commands or automatic interventions are performed by the interpretation panel.
Measurement definitions follow the [Linux proc documentation](https://www.kernel.org/doc/html/latest/filesystems/proc.html)
and the [ps manual](https://man7.org/linux/man-pages/man1/ps.1.html).

## Host-key administration

Host-key trust is stored per user. First-use trust, changed-key rejection, and explicit revocation are covered in [SSH Connections and Host Keys](SSH-Connections-and-Host-Keys). Administrators should not globally bypass a user's trust decision to resolve a connection error.

## SSH key exchange report

**Settings → SSH security → SSH key exchange** counts the saved hosts of all users whose
last connection used a classical key exchange instead of the hybrid
post-quantum `mlkem768x25519-sha256`, and those that used the hybrid. The
classical hosts are grouped by negotiated method and the server's software
version; each row shows the number of hosts, the method, the version, the
date of the latest connection and a likely cause derived from the version. The
report names no user, host name or address: administrators do not see other
users' saved hosts elsewhere either. Users see the key exchange of their own
sessions in the status bar of the session.

| Server | Likely cause |
| --- | --- |
| OpenSSH 9.9 or later | The server's `KexAlgorithms` setting leaves `mlkem768x25519-sha256` out. |
| OpenSSH 8.5 to 9.8 | It offers only `sntrup761x25519-sha512@openssh.com`, which WebSSH does not implement. |
| OpenSSH before 8.5 | No post-quantum key exchange. |
| Other servers (Dropbear, network devices) | The server does not offer `mlkem768x25519-sha256`. |
| Target uses the hybrid | A jump host on the route uses a classical exchange. |

The cause is an estimate from the version; distributions may backport
algorithms. Hosts appear after their next connection; hosts behind an SSH
gateway are never listed. The report only reads and needs an administrator
session; `GET /admin/api/key-exchanges` returns the same data as JSON and
answers 404 while the admin panel is disabled. Connections are not written to
the audit log for this report.

## Operational health

- `GET /health` proves process liveness.
- `GET /ready` checks whether the instance can accept work.

Readiness fails during maintenance, shutdown admission closure, database failure, or a failed data-directory probe. Details are in [Health Checks and Troubleshooting](Health-Checks-and-Troubleshooting).

## Administration checklist

1. Keep at least one tested local administrator and recovery path.
2. Require HTTPS and a trusted reverse proxy for Internet exposure.
3. Review disabled accounts, linked identities, and host-key changes regularly.
4. Export or forward audit data according to the required retention period.
5. Test native backups and restores on a separate instance.
6. Monitor capacity and temporary disk usage before raising quotas.
7. Apply upgrades only after reviewing configuration changes and release notes.

## Managing a connected SSH server

Open **Server management** in Diagnostics to browse the connected server's
overview, services, containers and processes. Search the resource lists and
select a resource to inspect its details, read logs or review an action. The
server header identifies the connected host and account. Overview resource
shortcuts lead to the corresponding inventory; selecting a resource retains
the current search and status filter. On desktop, navigation, inventory and
details occupy distinct columns; narrow screens use a horizontal tab bar.
The Diagnostics summary also opens each resource category directly. Resource
history is open by default; technical tables remain collapsed. The expanded
view uses the available width for metrics and resource navigation. Opening
management temporarily returns expanded Diagnostics to its sidebar and restores
the expanded view on close if the same session is still active. Only one
management dialog can be open at a time.
The overview uses the existing session measurements and inventory; it does not
start a second background monitor. Inspection uses separate SSH exec channels
and does not insert commands into the interactive terminal.

Read-only views include the last 100 journal/container log lines, newest first.
Docker stdout and stderr entries are merged by their timestamps while
continuation lines retain their order. Action confirmation appears above the
resource details and logs and is brought into view before execution. Other
read-only views include selected
container metadata, process identity and system resource information. Commands
have a 15-second deadline and a combined 64 KiB output limit. The SSH account's
remote permissions still apply.

Mutating controls are disabled by default. An administrator enables service
and container start/stop/restart, process TERM and reboot requests under
**Settings → Administration → Features → Server operations**; no restart is
needed. Setting `SERVER_OPERATIONS_ENABLED` in the environment fixes the switch
to that value, and Administration then shows it as controlled by the
environment.
This permits users to request these operations only through SSH sessions they
own; it does not grant remote privileges.

Each mutation requires an exact-command preview, deliberate confirmation and
WebSSH reauthentication under the existing account step-up policy. A recent
strong authentication may satisfy that policy. Confirmations expire after
90 seconds, are bound to the account login and SSH connection, and can be used
only once. Reboot additionally requires typing the connection's host.

Optional sudo uses `sudo -n`; WebSSH never collects a remote sudo password.
Container mutations use the full immutable container ID resolved by inspection,
not its potentially reused name. Process termination uses Linux pidfds and
checks the inspected process start time before sending TERM. This requires
remote Python 3 with `os.pidfd_open` and `signal.pidfd_send_signal`, a supporting
kernel, and sufficient permissions. Unsupported targets require manual
inspection and administration; WebSSH does not fall back to an unsafe PID-only
kill. There is no force-kill control.

A successful reboot command means **requested**, not a verified completed
reboot. A disconnect, timeout or output overflow during a mutation has an
**unknown** outcome: inspect the server before another action. WebSSH does not
automatically retry. The audit records action types and outcomes, not remote
output or credentials.
