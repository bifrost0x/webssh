# Upgrading, Rollback and FAQ

Treat an upgrade as an application-image change against persistent state. Keep
the data volume intact unless a verified restore is explicitly required.

## Before upgrading

1. Read the release notes.
2. Create a native backup and download it to encrypted off-host storage.
3. Verify the archive.
4. Record the deployed image digest.
5. Keep the previous immutable image available.
6. Confirm free disk space and the container restart policy.
7. Record any Compose overlays and external secret files.

## Compose upgrade

```bash
docker compose pull webssh
docker compose up -d
docker compose ps
docker compose logs --tail=200 webssh
```

With production and LDAP overlays, use the same ordered file list for pull,
config inspection, and startup:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  -f docker-compose.production.yml \
  config

docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  -f docker-compose.production.yml \
  pull webssh

docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  -f docker-compose.production.yml \
  up -d
```

Use all Compose files from the same release or commit. The production overlay
preserves established resource limits, temporary mounts and custom runtime paths.
Additional restrictions are explicit in `docker-compose.hardened.yml`; append it
to every command only when that deployment has been configured and tested for it.
Deployments that relied on the restrictions the production file carried
before 2.4 must add the hardened overlay when they update the Compose files;
otherwise recreating the container drops those limits. Image-only upgrades do
not change container settings. Review the merged
configuration before recreating containers; keep data and recovery volumes intact.

## v3.4.0 compatibility

The [3.4 release notes](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.4.0.md)
cover the published changes. 3.4 replaces the Python server with a Go
server. The first start migrates the 3.3 data once and leaves it unchanged,
everyone signs in once, and the image no longer contains a shell or Python.
Read
[Upgrading to 3.4](Upgrading-to-3.4) before the update: it lists every
visible change, the way back to 3.3 and how to remove the 3.3 data
afterwards. Update the Compose file together with the image. The 3.3 file
still starts 3.4 and its health check still works, but overrides that start
a shell, `gunicorn` or `python` do not.

The maintenance releases
[3.4.1](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.4.1.md)
and [3.4.2](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.4.2.md)
need no migration step. 3.4.1 ends terminals without a browser after
`SESSION_DETACHED_TIMEOUT_SECONDS` (default one day; `0` keeps the 3.4.0
behaviour).

[3.4.3](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.4.3.md)
needs no migration: automation steps keep running on the host when WebSSH
restarts, and the hosts of a run work in parallel
(`AUTOMATION_MAX_PARALLEL_HOSTS`, default 4). The way back to 3.4.2 stays
possible by changing the image tag: 3.4.2 starts on the data 3.4.3 wrote
and keeps hosts, runs, schedules and the mark **This host runs WebSSH**.
3.4.3 keeps its open automation steps in `DATA_DIR/go/automation-jobs.db`,
which 3.4.2 does not read. Check these before upgrading:

- Hosts run in parallel, up to four at a time, also in existing workflows
  and in schedules approved before the upgrade; they are not reviewed
  again. Set `AUTOMATION_MAX_PARALLEL_HOSTS=1` if hosts must be updated one
  after the other, for example redundant DNS or HA pairs. The setting
  applies to the whole instance.
- Sudo steps still need passwordless sudo (`sudo -n`).

[3.4.4](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.4.4.md)
needs no migration and keeps the data and schemas of 3.4.3. Detached steps on
BusyBox hosts end with their real status instead of unknown. With stop on
error the first host of a run now runs alone and the others start only after
it succeeded, also in workflows and schedules approved before the upgrade;
such runs take longer. The way back to 3.4.3 stays possible by changing the
image tag.

[3.4.5](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.4.5.md)
fixes the SFTP file manager on Windows servers. 3.4.4 was not published;
3.4.5 contains all of its changes, so the notes above apply when you come
from 3.4.3. No migration runs, and the way back to 3.4.3 stays possible by
changing the image tag.

[3.5.0](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.5.0.md)
adds release binaries and a systemd unit for installations without Docker
([Install in LXC, Incus or Proxmox](Install-in-LXC-Incus-Proxmox)). The
server, its data and its configuration are those of 3.4.5: no migration
runs, and the way back to 3.4.5 stays possible by changing the image tag.

[3.6.0](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.6.0.md)
raises the default transfer limits to 5 GiB (`MAX_UPLOAD_SIZE` was 100 MiB):
check that the reverse proxy accepts uploads of that size, or set
`MAX_UPLOAD_SIZE=104857600` to keep the earlier limit. No migration runs, and
the way back to 3.5.0 stays possible by changing the image tag.

## v3.3.0 compatibility

The [3.3 release notes](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.3.0.md)
cover the published changes. Use `ghcr.io/bifrost0x/webssh:3.3.0` or the verified
immutable digest in those notes. Existing Compose files keep working and there is no database
schema change; 3.2.0 can run on the same volumes again and opens hosts set to the
Herdr session mode with a plain shell. Check these before upgrading:

- Signing out keeps persistent tmux sessions running; a password change still
  ends them.
- New accounts need ASCII usernames (`[A-Za-z0-9_]`); existing names stay valid.
- `SESSION_TIMEOUT` must be a positive integer, otherwise the container stops
  with a configuration error.
- `RATELIMIT_REAUTH` defaults to `10 per minute`; an explicit value is kept.
- The `BACKGROUND_WORKERS` minimum rises by one. Quotas that already add up to
  the 128-worker ceiling stop the container with a configuration error.

A forgotten local password can now be reset from the host with
`flask reset-password`; see
[Users and Account Management](Users-and-Account-Management#forgotten-password).

## v3.2.0 compatibility

The [3.2 release notes](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.2.0.md)
cover the published changes. Use `ghcr.io/bifrost0x/webssh:3.2.0` or the verified
immutable digest in those notes. Existing Compose files keep working unchanged and
there is no data format change, so 3.1.0 can run on the same volumes again.
Application code under `/app` is now read-only for the service user: an offline
`backup create` without `--destination` writes to the recovery directory instead of
`/app`, and a custom write path under `/app` without its own volume stops the
container at start. Unraid users can install from the template described in
[Install on Unraid](Install-on-Unraid).

## v3.1.0 compatibility

The [3.1 release notes](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.1.0.md)
cover the published changes. Use `ghcr.io/bifrost0x/webssh:3.1.0` or the verified
immutable digest in those notes. Existing 3.0 Compose files keep working unchanged; the new
`SOCKS_REMOTE_DNS_ALLOWLIST` and `SOCKS_PROXY_MAX_RECORDS` settings are optional.
The upgrade adds database columns and a per-user SOCKS5 proxy store. Keep the
3.0.0 image and the complete pre-upgrade volumes for rollback, and do not start
3.0.0 on data used by 3.1: it ignores SOCKS5 routes and would connect routed
hosts directly. Reload open browser tabs after upgrading.

## v3.0.0 compatibility

The [3.0 release notes](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v3.0.0.md)
cover the published changes and changed defaults. Use `ghcr.io/bifrost0x/webssh:3.0.0`
or the verified immutable digest in those notes. Existing Compose files from 2.7
keep working unchanged; see the [version 3 guide](https://github.com/bifrost0x/webssh/blob/main/docs/webssh-3.md)
for configuration ownership during upgrades. Keep the 2.7 image and the complete
pre-upgrade volumes for rollback; do not assume 2.7 can open a database already used by 3.0.

## v2.7.0 compatibility

The [2.7 release notes](https://github.com/bifrost0x/webssh/blob/main/docs/releases/v2.7.0.md)
cover the published changes. Use `ghcr.io/bifrost0x/webssh:2.7.0` or the verified
immutable digest in those notes.
Reload open browser tabs after upgrading to load the SSH interactive-authentication
dialog. PAM challenges belong to SSH server authentication, separately from
WebSSH account MFA; standalone Quick SFTP retains password/key authentication.
Test the actual server and jump-host authentication policy before broad rollout.

Persistent tmux is selected explicitly for new connections. Existing tmux
sessions remain on the remote server. Folder synchronization into a tmux shell
requires manual, session-local Bash prompt setup; see
[tmux synchronization](Terminal-and-Persistent-tmux-Sessions.md#folder-synchronization-in-an-existing-tmux-shell).
No shell startup files are changed automatically. SFTP chmod and server
mutations remain disabled by default.

WebSSH now distributes under Apache License 2.0 with retained notices. See the
[licensing guide](https://github.com/bifrost0x/webssh/blob/main/docs/licensing.md).
Keep all pre-upgrade data and matching secrets. The earlier command-set format
boundary below still applies when downgrading past 2.6.

## v2.6.0 compatibility

Keep a complete pre-upgrade data backup, matching secrets and the previous image digest.
Session profile metadata is migrated additively; private host context is included in
native backups. After using new parameterized `argv` command-set steps, older releases
cannot read the affected collection. Remove these sets through the updated UI before
an image-only downgrade, or restore the complete pre-upgrade data/secret backup into
an isolated installation. Do not assume that changing the image alone reverses new formats.
See [data storage](Data-Storage-and-Persistence.md) for the collection contract.

SFTP permissions and server mutations remain disabled by default. Uncomment
`SFTP_CHMOD_ENABLED=true` or `SERVER_OPERATIONS_ENABLED=true` under Compose
`environment` only when required, then recreate the service. Use all Compose files
from the same release. The flags grant no additional remote privileges.
See [SFTP permissions](SFTP-File-Workspace-and-Transfers.md) and
[server operations](Administration-Audit-and-Diagnostics.md) for prerequisites and limits.

## Post-upgrade verification

- `/health` returns 200.
- `/ready` returns 200.
- The account menu and **Settings** show the expected WebSSH version.
- Administrator and standard-user login work.
- Existing stored-key metadata is readable.
- A direct SSH terminal opens.
- Host-key trust behaves as expected.
- SFTP listing and a small transfer work.
- Optional identity providers work.
- Logs show no migration, maintenance, or permission error.

Browser tabs opened before an upgrade may still run an incompatible client.
WebSSH rejects the mismatch before restoring or registering runtime sessions.
Clients that support the wire-revision check reload once and then show a
persistent manual reload action instead of retrying in a loop. A 3.3 tab
talks to `/socket.io/`, which 3.4 answers with 410 `version_unsupported`;
reload that tab. Clear an intervening proxy or browser cache if a current tab
still reports a mismatch.

## Image-only rollback

If the new runtime fails but persistent data is intact, stop the candidate and
start the previously recorded immutable image against the same `/app/data`
volume. Do not restore or rewrite data merely to roll back the image.

After rollback, verify readiness, login, stored keys, terminal access, and SFTP.
Tabs from a wire-revision-aware newer image detect that the older server omits
or reports a different revision and reload once to fetch that server's bundle.
Reload manually if a tab remains disconnected after the rollback.
If the newer application migrated data beyond the older version's supported
schema, image-only rollback may be blocked; consult release notes and the native
backup compatibility result before forcing any change.

From 3.4.3 back to 3.4.2 the image-only rollback works: 3.4.3 leaves the
database schema of 3.4.2 as it is, and CI starts the released 3.4.2 image on
data that 3.4.3 wrote, runs automation there and upgrades again
(`tests/image/rollback.sh`). A step that was still on its host when 3.4.3
stopped shows as interrupted in 3.4.2 and is collected after the next
upgrade.

From 3.4.4 back to 3.4.3 the image-only rollback works as well: 3.4.4 keeps
the data and schemas of 3.4.3, and `tests/image/rollback.sh` now starts the
released 3.4.3 image. The same holds for 3.4.5, the first published release
after 3.4.3.

From 3.5.0 back to 3.4.5 the image-only rollback works: 3.5.0 runs the
server of 3.4.5 on the same data.

From 3.6.0 back to 3.5.0 the image-only rollback works: 3.6.0 changes no
schema and writes no data that 3.5.0 cannot read, and
`tests/image/rollback.sh` starts the released 3.5.0 image. 3.5.0 keeps an
explicit `MAX_UPLOAD_SIZE` and uses its own defaults of 100 MiB for files and
500 MiB for folder archives where none is set.

From 3.4 back to 3.3 the image-only rollback works until `webssh legacy purge`
has run, because 3.4 keeps the 3.3 data unchanged. Changes made in 3.4 are not
visible in 3.3, and 3.4 backups do not restore there. See
[Way back to 3.3](Upgrading-to-3.4#way-back-to-33).

## Restore rollback

Use restore only when persistent state is damaged or an intentional state
rollback is required. Restore is destructive and invalidates all browser
sessions. Prefer a backup produced by the same or an older compatible schema.
Backups from a newer schema are rejected by an older WebSSH release.

See [Backup, Restore and Secret Rotation](Backup-Restore-and-Secret-Rotation).

## Frequently asked questions

### Can I run several WebSSH processes or replicas?

No. Live SSH connections, realtime connections, rate limits and quota state
belong to one process. A lock in `DATA_DIR/go/webssh.lock` refuses a second
server on the same data directory.

### Is Redis still supported?

No. Since 3.4 rate-limit counters live in the process and start empty after
a restart. `RATELIMIT_STORAGE_URL` is accepted, ignored and named in a
startup warning; remove the Redis service once the way back to 3.3 is no
longer needed.

### Is WebSSH end-to-end encrypted?

No. HTTPS protects browser-to-WebSSH traffic and SSH protects
WebSSH-to-target traffic. The WebSSH process necessarily sees terminal and file
data between those links.

### Are SSH passwords stored?

Connection and jump-host passwords are not written to profiles, the database,
or audit logs. They are used during connection establishment and references are
dropped afterward. Saved passwords are optional and stored encrypted. The Go
runtime cannot guarantee secure zeroing of secret bytes in process memory.

### Why did tmux fall back to a normal shell?

tmux must be installed and usable on the remote host. If unavailable, WebSSH
opens a regular shell.

### Why does `/ready` fail while `/health` succeeds?

`/health` proves only that the process can answer. `/ready` also checks runtime
admission, maintenance mode, SQLite, and writable durable storage.

### Can LDAP users use a local password as fallback?

No. LDAP linking makes primary authentication exclusively directory-managed,
removes the dormant local password and an incompatible OIDC mapping, and
prevents privilege mapping. Existing local MFA factors remain available after
successful LDAP authentication. Keep a separate local break-glass administrator.

### Does disabling LDAP restore old passwords?

No. Disabling the overlay removes LDAP routes and invalidates linked sessions,
but linked accounts do not regain old local credentials. Unlinking a user while
LDAP is operational requires setting a new local password.

### Does a native backup include LDAP secrets?

LDAP identity mappings in the SQLite database are included. The separate bind
password and CA secret volume is intentionally excluded.

### Why was a changed SSH host key rejected?

WebSSH stores first-use trust persistently. A changed key can indicate a server
rebuild, DNS/IP reassignment, or interception. Verify the new fingerprint out of
band, remove the old trust record deliberately, and reconnect.

### Which WebSSH version is running?

Signed-in users see it at the bottom of the account menu (on phones: **More**,
then the user name) and, on wide screens, in the **Settings** side panel, for
example `3.0.0 (1a2b3c4)`. The part in parentheses is the source commit of an
official image; builds between releases keep the last release number but a
different commit. Sign-in pages do not show the version.

### Can I use a CDN for frontend libraries?

No. The frontend and its pinned third-party libraries are built into the
program and served by WebSSH itself, so it works offline. Loading libraries
from a CDN at runtime would bypass that integrity model.

### Where is persistent data stored?

Under `DATA_DIR`, which defaults to `/app/data`; a source build sets its own
absolute path. See [Data Storage and Persistence](Data-Storage-and-Persistence).

### Why does a custom path under `/app` report `Permission denied`?

Application code under `/app` belongs to root and is read-only for the service
user. Only `/app/data` and `/app/recovery` are writable. A setting such as
`DATA_DIR=/app/custom` without its own volume would also lose its contents on
every image update, so mount a volume at that path or keep the defaults.
Offline CLI backups without `--destination` therefore go to the recovery
directory instead of `/app`; the command prints the archive path.

### I forgot my password, and I am the only administrator

Reset it from the host:

```bash
docker compose exec webssh \
  /app/webssh reset-password --username <name>
```

See
[Users and Account Management](Users-and-Account-Management#forgotten-password).

### How do I report a vulnerability?

Do not open a public issue. Use the repository's private
[security-advisory form](https://github.com/bifrost0x/webssh/security/advisories/new)
or the contact listed in `SECURITY.md`.
