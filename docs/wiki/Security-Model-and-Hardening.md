# Security Model and Hardening

WebSSH is a privileged gateway: it receives SSH credentials, opens remote sessions, processes terminal data, and transfers files. HTTPS protects browser traffic in transit, but WebSSH itself necessarily sees the material needed to perform those operations. It is not end-to-end encrypted between the browser and the SSH server.

## Trust boundaries

Protect all of the following as sensitive systems:

- the WebSSH host and container runtime;
- `DATA_DIR`, its backups, and the persisted `SECRET_KEY`;
- the reverse proxy and TLS private keys;
- LDAP bind, OIDC client and other infrastructure credentials;
- administrator browsers and accounts;
- networks from WebSSH to SSH, SMB, LDAP, OIDC, and DNS endpoints;
- directories shared as local sources (`LOCAL_SOURCES_FILE`): every account
  they are shared with acts on them as the WebSSH process, and WebSSH is the
  only check between those accounts (see [Local Directories](Local-Directories)).

A compromise of the WebSSH process or its host can expose active terminal/file data and credentials supplied to it.

## Built-in controls

WebSSH includes:

- CSRF protection and an origin check for every state-changing HTTP request, and an `Origin` check on the realtime WebSocket;
- `HttpOnly`, `SameSite=Lax` session cookies and `Secure` cookies in production;
- Content Security Policy, HSTS (in every profile unless `DEBUG=true`; see `HSTS_MAX_AGE`), frame denial, MIME sniffing prevention, a referrer policy that names WebSSH to no other site, a permissions policy that turns off unused browser features, and a same-origin resource policy;
- one named Trusted Types policy for every place where a page turns text into markup or loads a script. Browsers that support Trusted Types check it in report-only mode: nothing is blocked, and a place that bypasses the policy is written to the audit log (see [policy reports](Administration-Audit-and-Diagnostics#policy-reports));
- processes whose memory and environment other programs of the same user cannot read and that write no core dump: the server, the health check and every other `webssh` command;
- per-user ownership checks for sessions, transfers, files, profiles, keys, and host-key data;
- bounded connection, transfer, temporary-storage, and background-work quotas;
- login, reauthentication, connection, backup, and default rate limits; second
  factors (TOTP, Recovery Codes) and the password change are also limited per
  account, so rotating source addresses does not extend guessing;
- per-account budgets for reachability checks and host discovery, which never
  log in and follow the SSH target policy;
- `Cache-Control: no-store` on dynamic pages and API responses;
- explicit SSH target policy and per-user host-key verification;
- [shared hosts](Shared-Hosts), off by default: the recipient acts on the host as
  the shared user, while the owner's key or password never leaves the server;
- sealed storage of private keys, saved passwords and second factors;
- security audit logging and administrator reauthentication;
- an optional Herdr integration that is off by default, runs only fixed
  commands in the user's own connected session and treats everything the
  remote host reports as untrusted text (see the
  [Herdr integration guide](Herdr-Integration));
- bounded maintenance, shutdown, backup, and restore workflows;
- a container image without a shell or operating system packages that runs
  as a non-root user; the program is root-owned and read-only for that user,
  so a compromised process cannot change what later starts or health checks
  run.

These are defense layers, not a reason to expose a default homelab configuration directly to the Internet.

The parsers of untrusted input (protocol messages, archives, configuration,
host output) have fuzz targets. Pull requests replay their saved inputs; a
nightly run lets every target search for new ones.

A native installation runs in the systemd sandbox of `deploy/systemd/webssh.service`.
An AppArmor or SELinux profile can be added on top; the access checklist and an
example profile are in
[Install in LXC, Incus or Proxmox](Install-in-LXC-Incus-Proxmox#apparmor-or-selinux-on-top-of-the-unit).

## Production baseline

For Internet exposure:

1. Use `docker-compose.production.yml` in addition to the base Compose file.
2. Terminate modern HTTPS at a maintained reverse proxy.
3. Bind WebSSH to loopback or a private network, not a public interface.
4. Set exact HTTPS `CORS_ORIGINS`; never use a wildcard. Set `ALLOWED_HOSTS` to the names you open WebSSH with, so pages that rebind their DNS name to your server are refused.
5. Set `TRUSTED_PROXIES` to the exact number of trusted proxy layers.
6. Keep `SESSION_COOKIE_SECURE=true`.
7. Disable public registration and browser admin bootstrap.
8. Confirm that production's mandatory internal-target blocking matches the intended SSH target network.
9. Set `TRUSTED_PROXY_CIDRS` together with `TRUSTED_PROXIES` so that only your proxies can set forwarded headers.
10. Protect and test backups, recovery codes, and the local administrator path.

## SSH credentials and private keys

![Diagram: where WebSSH stores SSH keys and what a stolen sign-in, a stolen backup or a taken-over server reaches](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/ssh-keys.png?raw=true)

Where a key lives and what a stolen sign-in, a stolen backup or a taken-over server reaches.

Stored SSH private keys, saved passwords, TOTP secrets and provider secrets
are sealed with AES-256-GCM. The keys are derived with HKDF-SHA256 from
`SECRET_KEY` and the keyring material in `DATA_DIR`; each ciphertext is
bound to the table, column and row it belongs to. A copy of the database
alone opens nothing, but a running, fully compromised server that holds the
secret can decrypt everything it stores.

Prefer scoped remote accounts, least privilege, short-lived credentials where possible, and SSH server-side restrictions. Never write passwords, tokens, or private-key contents to logs.

## Host-key verification

WebSSH uses a per-user known-hosts store and trust-on-first-use workflow. A newly trusted key is pinned. A changed key is rejected until the discrepancy is independently investigated and the old trust record is explicitly revoked.

Do not train users to accept changed keys as routine. Validate the remote host's fingerprint through a separate channel.

## Post-quantum readiness

No quantum computer can break RSA or elliptic-curve cryptography today. The
present risk is traffic recorded now and decrypted once one exists; the key
exchange protects against that. WebSSH uses a hybrid post-quantum exchange
where the other side supports it and falls back to a classical one where it
does not.

- **WebSSH to SSH servers:** the hybrid `mlkem768x25519-sha256` is offered
  first and used with every server that supports it (OpenSSH 9.9 or later
  with default settings). The session shows it; jump hosts count, SSH
  gateways are not shown. See
  [SSH Connections and Host Keys](SSH-Connections-and-Host-Keys#key-exchange-and-post-quantum-protection).
- **Browser to WebSSH:** WebSSH serves plain HTTP and relies on your reverse
  proxy for TLS; the default `docker-compose.yml` has no TLS at all. Only an
  HTTPS proxy that negotiates `X25519MLKEM768` protects terminal output,
  typed passwords and file transfers on this path. See
  [Reverse Proxy](Reverse-Proxy-and-Subfolder-Deployment#post-quantum-tls).
- **WebSSH to identity providers:** OIDC, LDAP over TLS and GitHub sign-in
  use the Go TLS client, which offers `X25519MLKEM768` first. Providers that
  do not support it, or support only TLS 1.2, get a classical exchange
  without a warning.
- **WebSSH to SMB shares:** SMB connections have no post-quantum protection.
- **Stored data:** keys and secrets are sealed with AES-256-GCM and derived
  with HKDF-SHA256. Passwords are hashed with Argon2id; accounts migrated from
  the Python release keep their bcrypt hash until the next sign-in. Known
  quantum algorithms do not threaten these at their sizes. Backups may
  contain `SECRET_KEY`; see [Data at rest and backups](#data-at-rest-and-backups).
- **Signatures are mostly classical:** SSH host keys, TLS certificates and
  passkeys. Stored SSH user keys can be `ssh-mldsa44-ed25519` (ML-DSA-44
  with Ed25519, OpenSSH 10.6); see
  [SSH Connections and Host Keys](SSH-Connections-and-Host-Keys#key-exchange-and-post-quantum-protection).
  The weakness of a signature matters only for an active attack at the time
  of use, not for recorded traffic.

## Identity-provider hardening

- LDAP: use `ldaps://` or StartTLS, validate the server certificate, use a read-only least-privileged service account, and restrict user/group filters.
- OIDC: use a trusted issuer, exact redirect URIs, a secret file, and explicit domain or subject policy where required.
- Passkeys: keep recovery codes offline and revoke lost authenticators promptly.
- Tailscale SSH: use tight WebSSH-user, target, and remote-user allowlists; the node identity is shared. Keep the Admin setting **Block ordinary SSH to tailnet nodes** enabled so ordinary password or key connections cannot reach tailnet hosts under that identity.

LDAP/AD authentication does not copy directory passwords into WebSSH. With the
secure default `LDAP_AUTO_PROVISION=false`, authentication requires an existing
local account and explicit directory link. Explicit
`LDAP_AUTO_PROVISION=true` may create only a non-admin account after a
successful verified LDAP bind and never claims an existing local username.

## Data at rest and backups

Accounts, factors, hosts, keys, commands, notes, runbooks, schedules, saved
passwords and settings live in the SQLite database `DATA_DIR/go/webssh.db`;
see [Data Storage and Persistence](Data-Storage-and-Persistence). Exports
(online backup and `webssh backup create`) leave out SSH private keys, saved
passwords, their assignments and the legacy automation vault. After a
restore, upload keys again, recreate and reassign saved passwords, and
review schedules that used them.

Exports keep account authentication data, including password hashes, MFA
data and provider secrets needed for account recovery, and may contain the
persisted `SECRET_KEY` and the keyring material. Commands, notes and run
history can still contain secrets that users typed into them. Encrypt
backups separately and restrict access and retention. Older 3.3 archives
are not rewritten and may still contain remote credentials. Recovery
archives written by `legacy purge`, `migrate --replace` and
`rotate-secret-key` keep the encrypted credentials for rollback; they are
not downloadable from the browser and need their own access control,
retention and cleanup.

## Vulnerability reporting

Do not disclose suspected vulnerabilities in a public issue. Follow the private reporting channels in the repository's `SECURITY.md`, such as a GitHub private security advisory or the listed security contact.

## Hardening verification

Before exposure, verify effective configuration rather than the intended `.env` alone:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  config
```

Then confirm HTTPS redirects, secure cookies, origin rejection, proxy IP handling, registration state, SSH target policy, host-key behavior, rate limiting, `/ready`, backup download expiry, and restore maintenance behavior.
