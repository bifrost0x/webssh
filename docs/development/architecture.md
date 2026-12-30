# Architecture

The Go server is one binary, `webssh`, built from one module
(`github.com/bifrost0x/webssh`). `cmd/webssh` wires the packages and
dispatches the subcommands; every capability lives in its own package
under `internal/`. The decisions behind this layout are in the
[architecture decision records](../adr/README.md), the contracts between
the packages and with the browser in [contracts.md](contracts.md), and the
upgrade from 3.3 in [data-migration.md](data-migration.md).

## References to the Python release

Comments, tests and documents in this repository refer to "the Python
release", "3.3", `config.py` or paths such as `app/…`. All of them mean the
last Python release, 3.3.1, as tagged `v3.3.1`
(<https://github.com/bifrost0x/webssh/tree/v3.3.1>); its source is not part
of the current tree. The tag is frozen, so these references stay valid and
are not rewritten in bulk.

## Capabilities

| Capability (user view) | Go packages |
|---|---|
| Sign-in and identity: local passwords, LDAP/AD, OIDC, GitHub, second factors, recovery, step-up, known devices, roles and permissions | `internal/auth`, `internal/auth/*`, `internal/accounts`, `internal/otp`, `internal/qrcode`, `internal/ldapproto` |
| Browser sessions: issue, expire, revoke | `internal/session` |
| Hosts: saved hosts and profiles, jump hosts, host identity, platform facts, profile exchange, outbound network policy | `internal/hosts`, `internal/ssh/hostkey`, `internal/netpolicy` |
| Host sharing: open a saved host of another account without its sign-in | `internal/sharing` |
| Key setup: move a saved host from password to key sign-in | `internal/keysetup` |
| Host operations: server operations, discovery, runtime inventory, host context and notes, session insights | `internal/hostops` |
| Terminal: interactive SSH, startup and post-connect commands, persistent sessions | `internal/terminal`, `internal/ssh/client` |
| Remote commands: one bounded way to run a command on a host | `internal/ssh/remotecmd` |
| Files: one workspace over SFTP, SMB and local directories, editor | `internal/files`, `internal/files/sftp`, `internal/files/smb`, `internal/files/local` |
| Transfers: uploads, downloads, host-to-host copies | `internal/transfer` |
| Secrets: credentials, keys, automation vault, encryption at rest | `internal/vault`, `internal/keyring` |
| Commands and settings | `internal/commands`, `internal/settings` |
| Automation: scheduled and permission jobs | `internal/automation`, `internal/cron`, `internal/jobs` |
| SSH gateway (WebSSH is the client) and Tailscale SSH | `internal/ssh/gateway`, `internal/ssh/tailscale` |
| Operation: backup, restore, secret rotation, maintenance, diagnostics, feature gates, admin CLI | `internal/backup`, `internal/operations`, `internal/admincli` |
| Audit | `internal/audit` |
| Limits: connection and storage quotas | `internal/quota` |
| Platform (Linux: Docker, Unraid): data directory permissions, time zone check | `internal/platform` |
| Upgrade from 3.3: one-time migration of `DATA_DIR`, restore of 3.3 backups, removal of the 3.3 data | `internal/migrate/legacy`, `internal/fernet` |
| Runtime: process, HTTP, realtime | `cmd/webssh`, `internal/httpapi`, `internal/realtime`, `internal/realtime/protocol`, `internal/config`, `internal/store`, `internal/fault`, `internal/principal`, `internal/buildinfo` |
| Testing: test doubles, the end-to-end seed and the recorded answers of the 3.3 release | `internal/principal/principaltest`, `internal/realtime/protocol/protocoltest`, `internal/store/storetest`, `internal/backup/backuptest`, `internal/e2eseed`, `internal/oracletest` |

## Packages

Kinds and allowed imports ([ADR 0003](../adr/0003-package-structure-and-modularity.md)):

- **entry** (`cmd/…`) may import every internal package.
- **foundation** imports only the standard library, allowlisted modules and other foundation packages.
- **capability** imports foundation packages, its own ancestors (`internal/files/smb` may import `internal/files`) and the packages in *May also import*. Never an edge package.
- **edge** imports foundation and capability packages, and other edge packages only when listed.

Packages whose name ends in `test` hold test doubles; only test files may
import them. The table below is checked: `go test ./internal/architecture`
fails when it differs from the package map in
`internal/architecture/packagemap_test.go`.

| Package | Kind | Responsibility | May also import |
|---|---|---|---|
| `cmd/webssh` | entry | Wiring and subcommands only; under the path `/app/entrypoint.sh` it also accepts the deprecated `flask --app start:app …` form until the next major release ([ADR 0011](../adr/0011-http-api-and-cli-surface.md)) | – |
| `internal/architecture` | foundation | Structural rules as tests (no production code) | – |
| `internal/buildinfo` | foundation | Release version and source revision of the binary | – |
| `internal/config` | foundation | Configuration from the documented environment variables, `DATA_DIR`, `SECRET_KEY`; same results as the 3.3 parser, with warnings for odd forms, list of variables accepted without effect ([ADR 0007](../adr/0007-legacy-data-migration.md)) | – |
| `internal/store` | foundation | SQLite access, transactions, versioned schema migrations; the only store for user data (no per-user files), each capability owns its tables | – |
| `internal/fernet` | foundation | Fernet tokens (tier C, official vectors), read only by the legacy migration | – |
| `internal/keyring` | foundation | Per-purpose keys from `SECRET_KEY` (HKDF), AEAD for every secret Go writes, rotation, browser-local namespace derivation ([ADR 0008](../adr/0008-keyring-for-secrets-at-rest.md)) | – |
| `internal/fault` | foundation | One error model: the catalog of stable codes, safe messages and their HTTP status, used by every transport | – |
| `internal/principal` | foundation | Who acts: the principal of a request or connection in the context, session revocations, the step-up action catalog | – |
| `internal/otp` | foundation | HOTP/TOTP (RFC 4226/6238, tier C) | – |
| `internal/qrcode` | foundation | QR code generation for enrolment (tier C) | – |
| `internal/ldapproto` | foundation | LDAP client for the subset WebSSH needs: bind, search, StartTLS, BER encoding, filter escaping | – |
| `internal/realtime/protocol` | foundation | Versioned realtime envelope, binary frames, close codes and the message type catalog, decoded strictly | – |
| `internal/principal/principaltest` | foundation | Test doubles: step-up service and revocation feed; imported by test files only | – |
| `internal/realtime/protocol/protocoltest` | foundation | Test double of a realtime connection for capability handlers; imported by test files only | – |
| `internal/store/storetest` | foundation | Throw-away databases for store tests; imported by test files only | – |
| `internal/cron` | foundation | Cron expressions and schedules (tier C) | – |
| `internal/platform` | foundation | Data directory owner and mode, time zone check, the identity of the running process for the own-host probe of automation (Linux only) | – |
| `internal/pyjson` | foundation | JSON text as the 3.3 release read and wrote it: duplicate member names (last wins), escaped lone surrogates, exact number texts, `ensure_ascii` strings; used by the legacy migration and by the capabilities that store or import 3.3-compatible documents | – |
| `internal/pystr` | foundation | Text rules of the 3.3 release its data depends on: `str.strip`, `isspace`, `isprintable`, `datetime.isoformat`, `canonicalize_hostname` (with the narrower IPv6 scope rule for dialing and host-key identity) | – |
| `internal/naming` | foundation | Comparison form of the names users give saved hosts, jump hosts, SOCKS5 proxies, SSH keys and saved passwords (trimmed, case-folded); unique per user | – |
| `internal/session` | capability | Browser sessions: issue, validate, expire, revoke | – |
| `internal/accounts` | capability | Users, administrators (`ADMIN_USERS`), roles and permissions (including host discovery), account lifecycle | `internal/session` |
| `internal/auth` | capability | Sign-in flow, provider and factor registries, known devices, assurance, recovery, in-process rate limits, one way to turn off a second factor | `internal/session`, `internal/accounts` |
| `internal/auth/stepup` | capability | Action-bound step-up: action catalog, grants bound to user, session and action ([ADR 0011](../adr/0011-http-api-and-cli-surface.md)) | `internal/session` |
| `internal/auth/local` | capability | Password sign-in, Argon2id hashing, bcrypt verification and rehash ([ADR 0009](../adr/0009-password-hashing.md)) | – |
| `internal/auth/ldap` | capability | LDAP and Active Directory sign-in | `internal/accounts` |
| `internal/auth/oidc` | capability | OpenID Connect sign-in | – |
| `internal/auth/github` | capability | GitHub sign-in | `internal/accounts` |
| `internal/auth/totp` | capability | TOTP second factor | – |
| `internal/auth/webauthn` | capability | Passkeys | – |
| `internal/audit` | capability | Audit events, retention and export | – |
| `internal/netpolicy` | capability | One policy for all outbound targets (roles `ssh`, `smb`, `socks`, `probe`; shared address classes; unrestricted by default, optional restriction via `BLOCK_INTERNAL_SSH`), resolve and admit once, tailnet rule independent of the Tailscale SSH switch ([ADR 0010](../adr/0010-outbound-network-policy.md)) | – |
| `internal/quota` | capability | Connection and storage quotas behind one policy mechanism | – |
| `internal/ssh/client` | capability | The only SSH dialer (terminal, Quick SFTP, automation, gateway, reachability probe): authentication, keys, jump hosts, SOCKS5, host key check | `internal/netpolicy` |
| `internal/ssh/hostkey` | capability | Known host keys and fingerprints | – |
| `internal/ssh/remotecmd` | capability | Run one command on a connected host with time, output and input limits; automation steps as jobs detached from the SSH session ([ADR 0012](../adr/0012-detached-automation-steps.md)) | `internal/ssh/client` |
| `internal/terminal` | capability | Interactive shells: output flow, input budget, startup and post-connect commands, persistent tmux session names | `internal/ssh/client`, `internal/ssh/hostkey`, `internal/ssh/remotecmd`, `internal/hostops`, `internal/ssh/tailscale` |
| `internal/hosts` | capability | Saved hosts and profiles, host catalog and identity, platform facts, profile exchange, workspace presets | `internal/ssh/client`, `internal/ssh/remotecmd`, `internal/quota`, `internal/ssh/tailscale` |
| `internal/sharing` | capability | Shares of saved hosts between accounts: who may open which host until when, checked on every use ([ADR 0013](../adr/0013-shared-hosts.md)) | – |
| `internal/keysetup` | capability | Moves a saved host from password to key sign-in: adds the public key on the host, tests it and changes the host only then | `internal/ssh/client`, `internal/ssh/remotecmd` |
| `internal/hostops` | capability | Server operations, discovery and reachability check behind their permission, runtime inventory, host context, notes (one model: saved host or none), session insights, overview status, service map scans | `internal/ssh/client`, `internal/ssh/remotecmd`, `internal/hostops/servicemap` |
| `internal/hostops/servicemap` | capability | Service map of a host: readers for Docker, open ports, nginx, Nginx Proxy Manager, Traefik and Caddy, the target of every route, findings and certificates; gaps are reported, never guessed ([ADR 0014](../adr/0014-service-map.md)) | – |
| `internal/ssh/gateway` | capability | Connections through an SSH gateway such as Warpgate (WebSSH is the client): selector, authentication strategy, browser prompts and readiness probe as a variant of the shared dialer | `internal/ssh/client`, `internal/ssh/hostkey` |
| `internal/ssh/tailscale` | capability | Tailscale SSH targets and shared-identity policy | `internal/ssh/client`, `internal/netpolicy` |
| `internal/files` | capability | Protocol-neutral file workspace, editor, backend registry, one preview path with the editor's decoding rule for SFTP and SMB | – |
| `internal/files/sftp` | capability | SFTP file backend | `internal/ssh/client`, `internal/ssh/remotecmd` |
| `internal/files/smb` | capability | SMB file backend, pool and diagnostics | `internal/netpolicy` |
| `internal/files/local` | capability | Local directory file backend: administrator-defined directories of the server, shared with accounts or roles | `internal/accounts` |
| `internal/transfer` | capability | Uploads, downloads, progress, host-to-host copies | `internal/files` |
| `internal/vault` | capability | Credentials, SSH keys, import of the legacy automation vault with the user's passphrase | – |
| `internal/commands` | capability | Commands and command sets | `internal/ssh/remotecmd`, `internal/quota` |
| `internal/automation` | capability | Automations and permission jobs | `internal/ssh/client`, `internal/ssh/remotecmd`, `internal/vault` |
| `internal/settings` | capability | Application and user settings, terminal appearance, onboarding | – |
| `internal/backup/backuptest` | capability | Test doubles of the maintenance switch and the restorer of 3.3 backups; imported by test files only | – |
| `internal/backup` | capability | Go backup format (versioned manifest, SQLite, optional `SECRET_KEY`), strict restore, online backup, secret rotation, maintenance mode | – |
| `internal/operations` | capability | Diagnostics, support report, security feature gates, instance status | – |
| `internal/httpapi` | edge | HTTP server, routing, middleware (session, CSRF, origin, client address from `TRUSTED_PROXIES` and `TRUSTED_PROXY_CIDRS`, limits), health, static files and frontend | – |
| `internal/jobs` | edge | Background job registry, single-owner execution | – |
| `internal/migrate/legacy` | edge | One-time, verified migration of a 3.3 `DATA_DIR` and of 3.3 backups (lenient paths); registry of steps per entity; `migrate --replace` and `legacy purge` | – |
| `internal/realtime` | edge | Native WebSocket endpoint, same-origin and allowlist check on every upgrade, connection lifecycle, dispatch | – |
| `internal/admincli` | edge | Administrator subcommands of `webssh` | – |
| `internal/idna2003` | foundation | IDNA 2003 host name conversion as 3.3 applied it, so the network policy sees one canonical form of every host | – |
| `internal/files/filestest` | capability | Test double: an in-memory file backend; imported by test files only | – |
| `internal/e2eseed` | edge | Applies the end-to-end seed to the Go stores and provides the test-only hooks; imported only by `cmd/webssh/e2e.go` (build tag `e2e`), never part of the release binary | – |
| `internal/oracletest` | foundation | Replays the recorded answers of the frozen 3.3 release for the differential tests; imported by test files only | – |

`internal/migrate/legacy` is the only package that knows the 3.3 schema
and file layout. It reads them and writes through the capabilities'
stores. `internal/fernet` implements the Fernet format for that purpose;
everything Go writes is sealed through `internal/keyring`
([ADR 0008](../adr/0008-keyring-for-secrets-at-rest.md)). The import of
the legacy automation vault in `internal/vault` is the one runtime reader
of a legacy format, because only the user's passphrase opens it.

Behaviour of the 3.3 release is not limited to the migration. Saved
hosts, jump hosts and SOCKS5 proxies keep their member order and unknown
members (`field_order`, `legacy_extra`); automations, commands,
credentials, SMB shares and settings are read and written through
`internal/pyjson`, and audit lines are encoded with it; the
`*_MAX_BYTES` limits measure the JSON as 3.3 wrote it; runbook digests,
which schedule approvals bind to, are computed over the 3.3 serialization;
and port fields of the host APIs accept what 3.3 accepted. These rules keep
stored data, limits and approvals unchanged across upgrades and a rollback.

## Extension points

Each extension point has a small interface defined by the package that
consumes it and a registry in the same package. Implementations are
registered in `cmd/webssh`. The interfaces use only standard library and
foundation types, so implementing them needs no import of the consumer's
kind-restricted peers.

| Extension point | Interface and registry | Implementations |
|---|---|---|
| File backends | `internal/files` | `internal/files/sftp`, `internal/files/smb`, `internal/files/local` |
| Sign-in providers | `internal/auth` | `internal/auth/local`, `internal/auth/ldap`, `internal/auth/oidc`, `internal/auth/github` |
| Second factors | `internal/auth` | `internal/auth/totp`, `internal/auth/webauthn` |
| Realtime message types | contract and catalog in `internal/realtime/protocol`, registry in `internal/realtime` | capability packages, in their `realtime.go` file |
| Background jobs | `internal/jobs` | capability packages (automation, backup, audit retention) |
| Migration steps per entity (read, write, verify) | `internal/migrate/legacy` | one file per entity in `internal/migrate/legacy` |

Wiring across kinds:

- **3.3 backups.** `internal/backup` declares the restore interface it
  needs for a legacy archive; `internal/migrate/legacy` implements it and
  `cmd/webssh` connects the two. `backup` never imports the edge package.
- **Audit, quotas, feature gates, step-up, permissions.** Consumers declare
  small interfaces; `cmd/webssh` passes `internal/audit`, `internal/quota`,
  `internal/operations`, `internal/auth/stepup` or `internal/accounts`
  values. No cross-capability import is needed.
- **HTTP and realtime.** Capabilities never import `internal/httpapi` or
  `internal/realtime`. They expose handlers on `net/http` in `http.go` or
  `http_*.go`, which also hold outbound HTTP clients (OIDC, GitHub API), and
  realtime handlers against `internal/realtime/protocol`; the edge packages
  mount them.

## Data

All state lives under `DATA_DIR` (`/app/data` in the image):

| Path | Content |
|---|---|
| `go/webssh.db` | the SQLite database (WAL while the server runs, a single file after a clean stop) |
| `go/keyring-material` | the keyring material, once no 3.3 data is left |
| `logs/.webssh-go/keyring-material` | the keyring material while 3.3 data exists (do not delete) |
| `logs/security_audit.log` | the audit log and its rotations |
| `secret_key` | the generated `SECRET_KEY`, unless it comes from the environment |

The store (`internal/store`) is the only writer of the database. Each
capability owns its tables, named with its owner prefix, and declares its
schema migrations in `schema.go`; the store refuses migrations that touch
another owner's objects and edited or removed migrations. Write
transactions are serialized and start with `BEGIN IMMEDIATE`; reads run on
read-only connections with a consistent snapshot.

The keyring (`internal/keyring`) derives one key per purpose from
`SECRET_KEY` and the keyring material with HKDF-SHA256 and seals with
AES-256-GCM. The associated data binds every ciphertext to its purpose,
table, column and row. The purposes and the associated data encoding are
stored formats and do not change.

The [Data Storage and Persistence](../wiki/Data-Storage-and-Persistence.md)
page describes the layout for operators.
