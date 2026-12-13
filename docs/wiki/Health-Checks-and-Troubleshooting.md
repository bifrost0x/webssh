# Health Checks and Troubleshooting

WebSSH has separate liveness and readiness endpoints.

## Liveness: `/health`

```bash
curl -fsS http://127.0.0.1:5000/health
```

An operating process returns HTTP 200 with:

```json
{"status":"ok"}
```

Liveness does not prove that the database, data directory, or runtime admission is ready. A supervisor can use it to detect a dead process without restarting an instance merely because it is intentionally in maintenance.

## Readiness: `/ready`

```bash
curl -fsS http://127.0.0.1:5000/ready
```

Readiness verifies:

- maintenance mode is inactive;
- the runtime lifecycle accepts new work;
- the SQLite database responds;
- the data directory passes its read/write probe.

A failed category produces HTTP 503. Use readiness for reverse-proxy or orchestrator traffic admission and during graceful shutdown.

## Container status

```bash
docker compose ps
docker compose logs --tail=200 webssh
```

If the service repeatedly restarts, inspect the first startup error rather than only the last health-check failure. Common causes are an invalid production configuration, missing/incorrect secret permissions, an unwritable data volume, or a port collision.

An unwritable data volume stops the container with an error such as `data directory /app/data: …; it must be owned and writable by the runtime user 99:100, and every directory above it must be searchable by that user, for example: chown -R 99:100 <host directory>`. Give the mounted host directory to that numeric user while the container is stopped; on Unraid see [Install on Unraid](Install-on-Unraid). When the error says `the file system is read-only for the runtime user`, ownership is not the cause: the native systemd unit allows writes only below `/var/lib/webssh` and `/var/lib/webssh-recovery`, so another `DATA_DIR` needs a drop-in as under [Adjusting the sandbox](Install-in-LXC-Incus-Proxmox#adjusting-the-sandbox).

## Browser cannot connect

Check in this order:

1. `/health` and `/ready` on the application host.
2. Reverse-proxy upstream address and port.
3. WebSocket upgrade forwarding for `<APPLICATION_ROOT>/ws`, including the `Origin` header.
4. Exact public scheme and host in `CORS_ORIGINS`.
5. Whether `TRUSTED_PROXIES` matches the real number of forwarding layers. The
   log warns once when requests carry forwarding headers at `0`, or arrive
   without them although proxies are trusted.
6. Secure-cookie behavior over HTTPS.
7. Subfolder prefix consistency if `APPLICATION_ROOT` is set.

An HTTP page with a `Secure` session cookie will not maintain an authenticated session. Do not disable secure cookies to mask a broken production TLS path.

If every sign-in or registration over `http://<host>` ends on "Your browser did
not keep the WebSSH session cookie", the browser discarded the `Secure` cookie.
Use HTTPS, or set `SESSION_COOKIE_SECURE=false` when WebSSH is only reachable on
a trusted network.

## SSH connection is rejected

Distinguish these failures:

- Target policy: `BLOCK_INTERNAL_SSH` or an allowlist rejected the resolved address.
- Capacity: global/per-user SSH or socket quota is exhausted.
- Network: DNS, routing, firewall, or SSH port is unavailable from the WebSSH host.
- Authentication: remote username, password, key, agent, or Jump Host chain failed.
- Host key: the server is unknown and awaits trust, or a pinned key changed.

For a changed host key, validate the new fingerprint independently before revoking the old record. Do not disable verification.

## SFTP or transfer problems

Bulk transfers use HTTP, so proxy body-size, buffering, and timeout settings can fail even when the terminal connection works. Also inspect:

- per-user and global transfer slots;
- temporary-byte quotas and free disk space;
- remote file permissions and SFTP subsystem availability;
- quick-connection lifetime and remote idle timeouts;
- upload size and editor-content limits.

The file workspace supports SFTP sources and opt-in SMB sources. If the SMB
control is disabled, confirm that `SMB_ENABLED=true` and a non-empty exact
`SMB_ALLOWED_TARGETS` allowlist reach the container. SMB remains default-off.

For SMB, test from the WebSSH container's network namespace rather than only
from the Docker host. The configured hostname or IP must resolve there and be
reachable on TCP 445. Services in separate Compose projects need a shared
external network or a LAN address published by the SMB host; WebSSH itself does
not expose an SMB port.

Use the workspace result to narrow the failure:

- connection rejected: verify allowlist, DNS, TCP 445, credentials, SMB 3.1.1,
  signing, encryption, and secure negotiation; for Active Directory or TrueNAS,
  try DNS domain `example.com` with username `alice`, or leave the domain empty
  and use a UPN such as `alice@example.com`; NetBIOS names may not be accepted;
- connection opens but listing fails: verify share name and list/read ACLs;
- root is labeled read-only: the account can list the root but the server
  denied both file and directory creation there;
- root access is unknown: the server could not conclusively answer one or more
  non-mutating access checks; test the intended operation;
- an upload or copy fails in a nested folder: inspect that folder's ACL, quota,
  free space, and delete/rename rights even if root write access was confirmed;
- replace is unavailable: grant atomic rename/delete-child rights or choose a
  new filename; WebSSH does not delete the old destination first.
- an editor reports manual recovery: preserve the named temporary and backup
  files, recover the newer verified content, and only then remove the artifacts;
- a move times out: refresh both source and destination folders before retrying
  because the server may have completed the rename after the browser lost its
  acknowledgement;
- cancellation remains pending: inspect the transfer reason and server logs;
  the first request is idempotent and its acknowledgement is authoritative, so
  repeated clicks are neither required nor useful.

For a server-side SMB connection failure, the dialog includes a reference such
as `SMB-A1B2C3D4E5F6`. Search the container log (`docker compose logs webssh`)
for that exact reference in `diagnostic_id`. The matching record contains the
result code (`result_code`) and the phase (`diagnostic_phase`):

- `target_resolution`: allowlist, DNS, or resolved-target handling;
- `transport_negotiate`: TCP 445 or SMB negotiation;
- `security_requirements`: SMB 3.1.1, signing, encryption, or secure negotiate;
- `session_authentication`: domain, username, password, or account state;
- `share_access`: share name, availability, or root ACL;
- `lifecycle`: quota reservation, publication, shutdown, or cleanup handling.

`cause_type` names only the kind of failure and `nt_status`, when present, is
the SMB status code in the form `0xC000006D`. WebSSH does not return or log the
underlying error message because it can contain credentials. A support report should contain the reference, result code,
phase, cause type, NT status, WebSSH version or commit, SMB server product and
version, and reproduction steps, but never the SMB password.

The transfer queue shows the stable reason returned by the server. A bare
generic failure is an unclassified problem; correlate it with the server log
and the `FILE_SOURCE_OPERATION` records of the security audit log (`operation`,
`result`).

## An upload fails

Each uploaded file is one HTTP request that streams through WebSSH to the
destination. WebSSH writes nothing on its own disk for an upload, so the
systemd sandbox, `PrivateTmp` or an AppArmor or SELinux profile do not need
file access for it. The exception are [local directory
sources](Local-Directories): there the upload is written by WebSSH itself,
and the unit and the profile must allow writing to the shared directory. The transfer queue names the cause; **What can I do?**
below the failed entry shows the next step, and for administrators also the
setting involved.

| Message in the transfer queue | Cause | How to check |
|---|---|---|
| "… exceeds the … upload limit." | The file is larger than `MAX_UPLOAD_SIZE` (5 GiB by default). The browser refuses it before sending. | The start-up log line `msg="transfer limits"` shows `upload_bytes`. Raise `MAX_UPLOAD_SIZE` (bytes) and the proxy limit together. |
| "A proxy in front of WebSSH refused the file size (HTTP 413)." | The reverse proxy's request body limit is below the file size (nginx allows 1 MiB without `client_max_body_size`; Cloudflare allows 100 MB on Free and Pro). | nginx error log: `client intended to send too large body`. The WebSSH log has `transfer.prepare` but no upload request. |
| "The proxy in front of WebSSH got no answer from WebSSH." | The proxy answered 502, 503 or 504: WebSSH is not running, restarting, or the proxy points to the wrong address. | `/ready`, the service or container status and the proxy's error log. |
| "The connection broke during the upload." | The request ended without an answer: a proxy time limit for the whole request (Traefik 3: `respondingTimeouts.readTimeout`, 60 seconds), a network break, or a restart of WebSSH. | Proxy access and error log at the time of the upload; see [Reverse Proxy](Reverse-Proxy-and-Subfolder-Deployment). |
| "The upload arrived without its size." | A proxy removed `Content-Length` from the request; WebSSH answers `411`. | Proxy configuration; uploads must reach WebSSH with their length. |
| "The destination is read-only." | The destination folder is on a read-only file system, for example a protective mount that takes over when the real share is missing. | In a terminal on the destination host: `touch <folder>/x` and `findmnt -T <folder>`. |
| "The destination has no free space left, or its quota is used up." | The destination file system is full (blocks or inodes) or, on SMB, the quota is reached. | `df -h <folder>` and `df -i <folder>` on the destination host. |
| "The destination server refused to write the file." | The SFTP server refused without saying why. OpenSSH reports a full disk, an exhausted quota and a read-only file system with the same status; WebSSH tells them apart only when the server offers `statvfs@openssh.com`. | `df`, `quota` and `findmnt` for the folder on the destination host. |
| "No write permission for the destination." | The SSH or SMB account may not create files in the folder. | `ls -ld <folder>` on the destination host, or the share ACL. |
| "Safe overwrite is unavailable for this destination." | Replacing needs an atomic rename the server does not offer, or the existing file belongs to another account, has special bits or is a folder. | [SFTP file workspace](SFTP-File-Workspace-and-Transfers). |
| "Too many transfers are running." | Every transfer slot of the user is in use (`QUOTA_TRANSFER_PER_USER`, 2 by default; `QUOTA_TRANSFER_GLOBAL`, 8): a running transfer, another tab, or a prepared upload that has not started yet (held for up to 5 minutes). | Wait or close other tabs. **Administration → Instance status → File transfers** lists the running transfers. |
| "The file operation timed out." | No data arrived for two minutes, or the destination did not answer in time. | Network to the destination and its load. |

Every upload that reaches WebSSH leaves a `FILE_SOURCE_OPERATION` record in the
security audit log with `operation=upload` and `result` (`COMPLETED` or the
error code). No such record means the request never reached WebSSH: look at
the proxy.

## LDAP/AD sign-in fails

Review the dedicated [LDAP troubleshooting sequence](LDAP-and-Active-Directory#troubleshooting). The most important distinction is whether service bind/search failed, the user did not match filters, TLS validation failed, user credential bind failed, or no enabled local account is linked to the resulting directory identity.

LDAP auto-provisioning is optional and disabled by default with
`LDAP_AUTO_PROVISION=false`. When explicitly enabled, WebSSH creates only a
non-admin account after a successful directory bind. Existing local usernames
are never claimed automatically, ambiguous or colliding identities fail
closed, and operators should retain a tested local break-glass administrator.

## OIDC sign-in fails

Verify issuer discovery, exact redirect URI, client secret file permissions,
state/nonce lifetime, system clock, and any allowed-subject/domain policy. An
email match does not replace the exact issuer-plus-subject identity link. For
MFA or administrator step-up failures, also verify the signed `acr`/`amr`
claims, configured assurance mappings, and provider support for requested
`prompt=login`, `max_age=0`, and `acr_values` parameters.

## Capacity symptoms

Slow or refused work can result from realtime-connection, SSH, transfer or background-job admission. Compare the operations view with every related limit (`MAX_SOCKET_CONNECTIONS`, `QUOTA_*`).

## Safe evidence collection

Open **Settings → Sign-in & security → Security overview → Support report** to generate a
local snapshot on demand. Select the affected area and optionally enter the
SMB reference shown by an error. Review the full JSON preview before copying
or downloading it. Nothing is sent to a support service automatically.

The report includes the WebSSH version, UTC generation time, feature
availability and local readiness checks. Administrators additionally receive
three allowlisted deployment flags. It excludes usernames, host addresses,
paths, logs, terminal contents and credentials. It does not test SSH targets
or identity providers; feature availability does not prove a successful
connection. Changing the report options clears the old preview. Add your
reproduction steps and the actual error time separately when sharing it.

When requesting help, include:

- exact WebSSH version or commit;
- deployment profile and sanitized effective Compose configuration;
- `/health` and `/ready` status;
- relevant log timestamps, diagnostic reference, phase, and error class;
- reverse-proxy product and URL path;
- whether the target is local, private, public, LDAP, OIDC, or Tailscale;
- steps to reproduce.

Remove passwords, cookies, tokens, private keys, recovery codes, bind credentials, and sensitive hostnames/IP addresses. Report suspected vulnerabilities privately as described in `SECURITY.md`.
