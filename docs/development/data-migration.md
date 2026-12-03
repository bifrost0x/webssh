# How the 3.3 data is migrated

WebSSH 3.4 replaces the Python release. Its first start on a `DATA_DIR`
written by 3.3 takes over all user data once, verifies it and then serves
from its own database. This page explains how that works and what it
guarantees. The steps for operators (before the update, the way back,
removing the 3.3 data) are in [Upgrading from 3.3](../wiki/Upgrading-from-3.3.md);
the decision behind the design is
[ADR 0007](../adr/0007-legacy-data-migration.md).

## Guarantees

- **The 3.3 data is only read.** The 3.3 database is opened read-only and
  every file with read-only flags. A digest of the 3.3 data is taken before
  and after the migration; any difference stops it. Because nothing is
  written there, the 3.3 data is the backup: the 3.3 image starts on it
  until `webssh legacy purge` removes it.
- **Nothing a user created is lost.** Every record is migrated, or left in
  place and listed in the report with a reason. Records above a current
  limit are migrated and reported, not dropped.
- **Verification is functional.** Every secret is decrypted with the 3.3
  scheme, sealed with the Go keyring and decrypted again. Password hashes
  are verified, TOTP codes computed for a fixed time, passkey parameters
  and host key fingerprints checked, and the records read back through the
  Go code paths.
- **All or nothing.** The new database is written to a staging file,
  closed so that no WAL file belongs to it, synced and renamed into place.
  A crash before the rename leaves the previous state, a crash after it a
  complete database. The migration record (version and digest of the 3.3
  data) lives inside the new database, so both appear together.
- **Fail closed.** Any error stops before the database is activated. The
  message names the entity, the user and the record, never a secret value.
  Damaged data of one user stops the whole migration; 3.3 still starts on
  the unchanged data.

## When it runs

At every start the server decides from the state of `DATA_DIR`:

| State | Action |
|---|---|
| no 3.3 data, no Go database | new installation |
| 3.3 data, no Go database | migrate, then serve |
| Go database whose recorded digest matches the 3.3 data | serve |
| Go database, 3.3 data changed since the migration (for example after a way back to 3.3) | stop and name `webssh migrate --replace` |
| 3.3 data present, Go database missing although a migration was recorded | stop and name `webssh migrate --replace` |
| 3.3 data removed with `webssh legacy purge` | serve |
| 3.3 data removed by hand | serve, with a warning at every start that the way back is gone |
| damaged Go database, or a partial or unknown 3.3 layout | stop without writing |
| keyring material missing or not matching the database | stop without writing |

Before it writes anything the migration also refuses to run while 3.3
still uses the data (SQLite and backup locks, a hot journal, a second
digest right before activation), while a 3.3 restore is unfinished, and
when the free space is too small for the new database.

Supported sources are everything 3.3 can read: its older database shapes,
older store document versions and backups in format v1 and v2. Structures
3.3 does not know stop the migration before anything is written.

## What is migrated

| Data | Handling |
|---|---|
| accounts, administrators, locks, identifiers | copied; ids are kept because stored references use them |
| local passwords | bcrypt hashes copied unchanged; rehashed with Argon2id at the next sign-in ([ADR 0009](../adr/0009-password-hashing.md)) |
| TOTP authenticators, passkeys, recovery codes | secrets re-sealed with the keyring; replay counters kept |
| LDAP, OIDC and GitHub identities, GitHub sign-in configuration | copied; the client secret is re-sealed |
| saved hosts, jump hosts, SOCKS5 proxies, SMB shares | copied with every field; older profile formats are lifted in memory |
| SSH keys | re-sealed; keys that 3.3 stored unencrypted are sealed and the report recommends the purge; keys Go cannot load are kept and marked unsupported |
| saved passwords and their assignments | re-sealed; versions and generations kept so automation approvals stay valid |
| global and per-user known hosts | every line kept in order, including hashed and revoked entries |
| commands, command sets, notes, host context | copied |
| automation runbooks, schedules, run history | copied; schedules whose approval no longer holds are marked for review |
| automation vault | stored unchanged; the user imports it with the passphrase, as in 3.3 |
| application and user settings | copied; defaults that 3.3 derived from the account's age are written explicitly |
| persistent tmux session names | copied byte for byte, so running sessions can be reattached |
| audit log | not migrated: 3.4 appends to the same `logs/security_audit.log` in the same format |
| browser sessions, remember and known-device cookies | discarded; every user signs in once |
| unfinished enrolments, step-up grants, OAuth states, factor bootstrap codes | discarded; the report names open bootstrap codes so administrators can issue them again |
| data of deleted accounts (`deleted_users/`) | left in place and listed |

Where 3.4 has a safer default than 3.3, an existing installation keeps
the 3.3 behaviour as an explicit setting, listed in the report; for
example host discovery stays allowed for the roles that had it.

## Where the Go files live

Go keeps everything it writes in `DATA_DIR/go/`, which holds only regular
files and directories, because 3.3 aborts a backup or restore on anything
else. The keyring material lives in `DATA_DIR/logs/.webssh-go/` while 3.3
data exists: 3.3 never packs `logs/` into an export and never removes it
on restore, so a 3.3 export made after a way back contains the Go database
without the means to decrypt its secrets
([ADR 0008](../adr/0008-keyring-for-secrets-at-rest.md)). After
`webssh legacy purge` the material moves into `go/`.

## The report

Every run writes a report as JSON (mode 0600) to
`DATA_DIR/go/migration-report-<UTC>.json` and into the migration record.
It counts the records per entity (migrated, flagged, kept in place,
discarded), lists the settings written explicitly, the discarded
short-lived state, the pending vault imports and the warnings. It holds no
secret values, plaintexts, hashes or tokens. Administrators see it once
after the update.

## Commands

All of them need the server stopped.

| Command | Effect |
|---|---|
| `webssh migrate --dry-run` | runs every check and step without activating anything and prints the report; creates nothing in `DATA_DIR` |
| `webssh migrate --replace` | keeps the current Go database as a verified backup in `go/` and migrates the 3.3 data again; the way out after a way back to 3.3 |
| `webssh legacy purge [--backup-to DIR \| --skip-backup] [--yes]` | writes and verifies a backup with the Go database, `SECRET_KEY` and the keyring material, then removes the 3.3 data; an interrupted purge continues at the next start |
| `webssh backup restore` | also restores backups written by 3.3 (format v1 and v2); they pass through the same migration |

`webssh rotate-secret-key` is refused while 3.3 data exists, because the
3.3 data, `--replace` and the restore of 3.3 backups depend on the current
secret.

## Code and tests

`internal/migrate/legacy` is the only package that knows the 3.3 schema
and file layout. It has one step per entity, each with a read, a write and
a verification, and writes through the capabilities' own stores. The
restore of 3.3 backups in `internal/backup` reaches it through an
interface that `cmd/webssh` wires.

The tests run against a golden data set produced by the 3.3 release with
synthetic secrets (`tests/golden`), against boundary and damaged cases, and
in the test lab with real SSH, SMB, LDAP and OIDC servers. They also check
that the 3.3 files are unchanged after every scenario. See
[tests/README.md](../../tests/README.md).
