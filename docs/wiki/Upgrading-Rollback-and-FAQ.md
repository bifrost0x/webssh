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

## Release notes

Each release has notes that say whether a migration runs, what to check
before the update and how far back the image can be changed:
[releases on GitHub](https://github.com/bifrost0x/webssh/releases) and their
[versioned source](https://github.com/bifrost0x/webssh/tree/main/docs/releases).
Coming from 3.3, read [Upgrading from 3.3](Upgrading-from-3.3) first; it
applies to an update straight to the current release as well.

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
Current clients reload once and then show a persistent manual reload action
instead of retrying in a loop. A 3.3 tab
talks to `/socket.io/`, which 3.4 answers with 410 `version_unsupported`;
reload that tab. Clear an intervening proxy or browser cache if a current tab
still reports a mismatch.

## Image-only rollback

If the new runtime fails but persistent data is intact, stop the candidate and
start the previously recorded immutable image against the same `/app/data`
volume. Do not restore or rewrite data merely to roll back the image.

After rollback, verify readiness, login, stored keys, terminal access, and SFTP.
Tabs opened with the newer image notice that the older server is a different
release and reload once to fetch its interface.
Reload manually if a tab remains disconnected after the rollback.
If the newer application migrated data beyond the older version's supported
schema, image-only rollback may be blocked; consult release notes and the native
backup compatibility result before forcing any change.

Since 3.4, every release keeps the data and schemas of the release before it
unless its notes say otherwise, so changing the image tag back to the
previous release works. The release checks start the previous
published image on data the new release wrote. An automation step that was still on
its host when the newer release stopped shows as interrupted in the older one
and is collected after the next update. A release that does not know the
post-quantum requirement (per host or in Administration) keeps the stored
values but does not enforce them: until the newer release runs again,
connections fall back to a classical key exchange where a server lacks the
hybrid one. Stored `ssh-mldsa44-ed25519` user keys stay in the vault but
cannot be used for logins by a release that does not know the type.

From 3.4 back to 3.3 the image-only rollback works until `webssh legacy purge`
has run, because 3.4 keeps the 3.3 data unchanged. Changes made in 3.4 are not
visible in 3.3, and 3.4 backups do not restore there. See
[Way back to 3.3](Upgrading-from-3.3#way-back-to-33).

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
Offline CLI backups without `--destination` go to `DATA_DIR/backups`, or to
the recovery directory while 3.3 data is still in `DATA_DIR`; the command
prints the archive path.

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
