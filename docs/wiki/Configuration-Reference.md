# Configuration Reference

WebSSH reads configuration from environment variables. A `.env` file next to the binary (`/app/.env` in the image, the checkout when you build from source) is read with the same parsing rules as in 3.3 and never overrides a variable that is already set, so values supplied by the operating system, container runtime, or secret manager take precedence. `PYTHON_DOTENV_DISABLED=true` turns the file off; a file that is not UTF-8, holds a NUL byte or is larger than 4 MiB stops the start.

Start from the repository's `.env.example`. The tables below describe the operational contract; check that file when upgrading because new options may be added.

## Core settings

| Variable | Purpose | Default or requirement |
|---|---|---|
| `SECRET_KEY` | Encrypts and signs security-sensitive state | When not set, WebSSH generates it and persists it as `DATA_DIR/secret_key`. Stored secrets also depend on the key material in the data volume. |
| `SECRET_KEY_FILE` | Absolute path of a file that holds the secret, in place of `SECRET_KEY`: a Docker or Kubernetes secret, or a file only the service user reads. The secret then is neither in the environment nor in the data directory | Not set. Used only while neither `SECRET_KEY` nor `DATA_DIR/secret_key` exists; a file that is missing, empty or unreadable then stops the start |
| `DATA_DIR` | Canonical SQLite, key, log, and generated-secret root | `/app/data`; the value must be an absolute path, a relative one stops the start. In the container it must also be on a mounted volume, because the rest of `/app` is read-only |
| `DEPLOYMENT_PROFILE` | Selects deployment safeguards | `homelab`; use `production` for Internet-facing deployments |
| `DEBUG` | Development mode: a missing `SECRET_KEY` is replaced by a temporary one | `False`; never enable in production |
| `HOST` | Application bind address of `webssh serve`; `--bind` overrides `HOST` and `PORT` | `127.0.0.1` outside the container |
| `PORT` | Application listen port of source installations. The default container command always listens on `5000`; publish a different host port instead, for example `-p 8080:5000`. The container health checks accept a server on `PORT` or on `5000`, so a custom command that binds `PORT` stays healthy | `5000` |
| `APPLICATION_ROOT` | URL prefix for subfolder deployments | Empty/root |
| `TZ` | Time zone for schedules and log times; an IANA name such as `Europe/Berlin`. POSIX rules such as `CET-1CEST,M3.5.0,M10.5.0/3` are not supported; an unknown value logs a warning and uses UTC | UTC |

Treat `SECRET_KEY` as long-lived installation state. Replacing it without the supported rotation workflow invalidates encrypted SSH keys and signed state. See [Backup, Restore and Secret Rotation](Backup-Restore-and-Secret-Rotation).

`SECRET_KEY_FILE` counts as a secret from the environment everywhere else: `rotate-secret-key` and a restore that brings another secret refuse to run, and trailing line feeds in the file are not part of the secret. With Docker Compose:

```yaml
services:
  webssh:
    environment:
      SECRET_KEY_FILE: /run/secrets/webssh_secret_key
    secrets:
      - webssh_secret_key
secrets:
  webssh_secret_key:
    file: ./webssh_secret_key
```

An installation that already has a secret keeps it: while `SECRET_KEY` is set or `DATA_DIR/secret_key` exists, `SECRET_KEY_FILE` is not read and the start logs a warning that says so. Releases up to 3.6.4 ignored the setting, so an installation that has it set already does not change its secret with the upgrade.

If WebSSH was once started without the setting, it created a new `DATA_DIR/secret_key` that does not match the data, and the start stops with `keyring_material`. Stop WebSSH, remove that file and set `SECRET_KEY_FILE` again; the data itself is unchanged.

Compose mounts the file with the owner and mode it has on the host, so the user of the container (uid 1000 unless changed) must be able to read it. To move an existing installation, put the current secret into the file (the value of `SECRET_KEY`, or the content of `DATA_DIR/secret_key`), then remove `SECRET_KEY` from the environment or delete `DATA_DIR/secret_key` while WebSSH is stopped.

Releases that do not know the setting (3.6.4 and older) ignore it. Before going back to one, set `SECRET_KEY` again or put the secret back into `DATA_DIR/secret_key`; otherwise the older release generates a new secret and cannot open the stored keys and passwords.

## Browser origin, proxy, and cookies

| Variable | Purpose |
|---|---|
| `CORS_ORIGINS` | Comma-separated browser origin allowlist for the realtime connection; WebSSH's own origin is always included and the scheme counts. Entries with a path are ignored with a warning |
| `ALLOWED_HOSTS` | Comma-separated DNS names WebSSH answers to, without scheme or port (`ssh.example.com,webssh.lan`). A request for any other name gets `421 Misdirected Request` before sign-in, the request body or the realtime upgrade, which stops DNS rebinding: a foreign page whose name was pointed at your server cannot pass as WebSSH's own origin. IP addresses, `localhost` and the hosts of `CORS_ORIGINS` are always served; `/health` and `/ready` answer every name. Behind a trusted proxy (`TRUSTED_PROXIES`) both the `Host` header and `X-Forwarded-Host` must be allowed. The proxy must set `X-Forwarded-Host` itself (nginx: `proxy_set_header X-Forwarded-Host $http_host;`) instead of passing on the client's header, and forward `Host` unchanged or proxy to an IP address; a proxy that rewrites `Host` to its upstream name needs that name in the list as well. Unset (default) serves every name, as 3.3 did, in every profile; the start then logs a hint. The browser registration of the first account (bootstrap, or open registration while no account exists) works only through an IP address, `localhost` or a name of this list, checked the same way for `Host` and `X-Forwarded-Host`; other names get 403 with that reason. The same applies when GitHub auto-provisioning would create the first account; LDAP provisioning always needs an existing local administrator and OIDC never provisions. New in 3.4 |
| `ALLOW_CORS_WILDCARD` | Allows `*`; homelab-only and rejected as a production origin policy |
| `HOST_DISCOVERY_ENABLED` | Offers manual SSH host discovery in a network range under Hosts → Find hosts. Default `true`; `false` in production |
| `SOCKETIO_ALLOW_ANY_ORIGIN` | With `CORS_ORIGINS=*`, realtime connections accept only pages served from the address used for WebSSH. `true` accepts any origin again; rejected in production. Default `false`; the name is kept from earlier releases |
| `TRUSTED_PROXIES` | Number of trusted reverse-proxy layers; `0` means none. Saved passwords and automation still work behind a TLS proxy at `0`: a page the browser loaded over `https://` from the same host counts as HTTPS. Set it to trust forwarded client addresses, together with `TRUSTED_PROXY_CIDRS` |
| `TRUSTED_PROXY_CIDRS` | Comma-separated networks or addresses (`10.0.0.0/8`, `172.18.0.5`) of the proxies whose forwarding headers count. Every proxy in a chain must be listed. Without it, `TRUSTED_PROXIES` above 0 trusts every direct client and logs a warning at every start (with `DEPLOYMENT_PROFILE=production` the warning names it as required; the start is not refused); host bits or invalid entries stop the start. `0.0.0.0/0`, `::/0` and `::ffff:0:0/96` (every IPv4 address) are accepted with a warning at start. These addresses are also exempt from the bound of 1024 HTTP connections per client source; with `TRUSTED_PROXIES` above 0 and no CIDRs that bound is off |
| `SESSION_COOKIE_SECURE` | Sends the session cookie only over HTTPS. Default `true` (`false` only with `DEBUG=true`); the homelab Compose file sets `false`. With `true`, browsers drop the cookie on plain `http://` addresses other than localhost and sign-in fails; the homelab profile warns at start while the value is not set explicitly |
| `SESSION_TIMEOUT` | Idle SSH session timeout in seconds; positive integer, default `1800` |
| `SESSION_DETACHED_TIMEOUT_SECONDS` | Ends a terminal without an attached browser tab after this many seconds, even while it prints output; with tmux only WebSSH's connection ends and the tmux session stays for a reattach. Counts from the last detach, or from the start if no tab attached. Whole number from `0` to `2592000` (30 days), default `86400`; `0` turns it off. Other values stop the start. New in 3.4.1; see [Capacity](Terminal-and-Persistent-tmux-Sessions#capacity) |
| `HSTS_MAX_AGE` | `max-age` of the `Strict-Transport-Security` header in seconds. Whole number from `0` to `63072000`, default `31536000` (one year). `0` tells browsers to forget an earlier pin at their next HTTPS visit. The header is not sent with `DEBUG=true`. New in 3.5.6 |
| `HSTS_INCLUDE_SUBDOMAINS` | Adds `includeSubDomains` to the header. Default `true`; set `false` when WebSSH runs on a name whose sibling names must stay reachable over plain HTTP. New in 3.5.6 |
| `SESSION_COOKIE_NAME` / `REMEMBER_COOKIE_NAME` | Cookie names, default `session` and `remember_token`. Give each instance its own names when several run on one host name, so they do not overwrite each other's sign-ins; the two names must differ. The known-device cookie follows the session name as `<SESSION_COOKIE_NAME>_device`, the CSRF binding cookie as `<SESSION_COOKIE_NAME>_binding`; `REMEMBER_COOKIE_NAME` must not use either |

The production profile requires explicit HTTPS origins, secure cookies, and explicit trusted proxies. Wildcard origins are not a production configuration. See [Reverse Proxy and Subfolder Deployment](Reverse-Proxy-and-Subfolder-Deployment).

## Registration and local authentication

| Variable | Purpose | Default |
|---|---|---|
| `REGISTRATION_ENABLED` | Allows public creation of additional local accounts. Can also be switched in Administration; the later change wins, see [Registration modes](Users-and-Account-Management#registration-modes) | `False`; production rejects `True` |
| `BOOTSTRAP_REGISTRATION_ENABLED` | Allows exactly one first administrator to be created in a fresh homelab database | Homelab default; disabled and rejected by the production profile |
| `ADMIN_PANEL_ENABLED` | Can disable the administrator panel | Enabled |
| `ADMIN_USERS` | Comma-separated existing usernames promoted at startup; listed names cannot be self-registered and these administrators cannot be demoted in the admin panel | Empty |

Prefer `webssh create-admin` for controlled deployments. Public registration is independent of LDAP and OIDC sign-in.

## SSH network policy

| Variable | Purpose |
|---|---|
| `BLOCK_INTERNAL_SSH` | Blocks SSH connections to loopback, private, link-local, and other protected targets according to the network policy |
| `SSH_ALLOWED_INTERNAL_NETWORKS` | Comma-separated private networks (CIDR or single addresses) that stay reachable while `BLOCK_INTERNAL_SSH=true`; see below |
| `PROXY_JUMP_REMOTE_DNS_ALLOWLIST` | Comma-separated exact hostnames a trusted bastion may resolve remotely; compared without case and final dot, entries that are not exact hostnames (IP literals, wildcards) are ignored with a startup warning |
| `SOCKS_REMOTE_DNS_ALLOWLIST` | Comma-separated exact target hostnames a trusted SOCKS5 proxy may resolve when `remote_dns=true` and internal targets are blocked; empty by default |
| `SERVER_OPERATIONS_ENABLED` | Optional authoritative environment override; otherwise Settings → Administration → Features controls reviewed, step-up protected service/container actions, process TERM and reboot. Product default: `false` |

While `TAILSCALE_SSH_ENABLED=true`, the Admin setting **Block ordinary SSH to tailnet nodes** (Settings → Administration → SSH security, enabled by default, no environment variable) refuses every non-Tailscale-SSH connection and probe to a Tailscale node address (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) that routes through `TAILSCALE_SSH_INTERFACE`; subnet-route and exit-node destinations are unaffected. See [Tailscale SSH](Tailscale-SSH#ordinary-ssh-over-the-tailnet).

`TAILSCALE_SSH_ALLOWED_REMOTE_USERS` lists the exact remote OS users Tailscale SSH may log in as; keep it in line with the tailnet SSH policy. Empty means no filter: every user the tailnet policy permits, `root` included, can be used, and the start logs a warning. See [Tailscale SSH](Tailscale-SSH#webssh-settings).

`BLOCK_INTERNAL_SSH=true` is appropriate for an Internet-facing gateway but can conflict with homelab use. Resolve and validate the exact target policy before enabling it. Host-key verification remains a separate control.

`SSH_ALLOWED_INTERNAL_NETWORKS` keeps `BLOCK_INTERNAL_SSH=true` in place and re-admits only the listed private networks, for example `10.20.0.0/16,fd00:20::/64`. It applies to direct targets, Jump Hosts, SOCKS5 proxy endpoints, locally validated SOCKS destinations and file-transfer connections, and it is accepted by the production profile. Entries must lie inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` or `fc00::/7`; host bits, broader networks or any other range stop startup. Loopback, link-local (including cloud metadata addresses), multicast, reserved and IPv4-mapped IPv6 addresses always stay blocked. Every connection admitted through the list is recorded in the security audit log (`SSH_INTERNAL_ALLOWLIST_ADMITTED`) and in the application log, with its role (`target`, `jump_host`, `socks_proxy`, `socks_target`, `file_transfer`, `automation_target`, `automation_jump_host`, `smb` or `probe`), host, address and port. While Tailscale SSH is enabled, listing `100.64.0.0/10` does not re-admit Tailscale node addresses routed through the tailnet interface for ordinary connections; see **Block ordinary SSH to tailnet nodes** above.

The outbound network policy (`BLOCK_INTERNAL_SSH`, `SSH_ALLOWED_INTERNAL_NETWORKS`, the tailnet rule) covers the connections users choose: SSH, SFTP, SMB, Jump Hosts, SOCKS5 proxies and host discovery. It does not cover the identity providers the operator configures: OIDC (`OIDC_ISSUER` and the endpoints it announces), GitHub sign-in and LDAP servers are reached directly, as in earlier releases, because they are often internal. OIDC and GitHub requests follow `HTTPS_PROXY`/`HTTP_PROXY` and do not follow redirects, and every OIDC endpoint must use `https`. Users cannot change these destinations.

`SOCKS_REMOTE_DNS_ALLOWLIST` is independent of the ProxyJump allowlist. Names are
canonicalized at startup; wildcards, IP literals and names with a port are
rejected. An entry permits remote resolution of that exact target name through
any saved proxy whose own endpoint passes policy. It does not permit access to
an otherwise blocked proxy endpoint. For example, an operator who trusts the
proxy at `10.20.0.10:1080` to resolve one private target could configure:

```dotenv
BLOCK_INTERNAL_SSH=true
SSH_ALLOWED_INTERNAL_NETWORKS=10.20.0.10/32
SOCKS_REMOTE_DNS_ALLOWLIST=db.private.example
```

Save the proxy separately in the UI and enable its **Resolve host names through
the proxy** option. WebSSH cannot validate the final IP chosen by remote DNS;
the example delegates that decision to the proxy. Without an exact allowlist
match, names are resolved and policy-checked locally instead. IP-literal
targets always follow address policy. See the complete
[SOCKS5 routing table](SSH-Connections-and-Host-Keys#socks5-proxies).

Loopback proxies require `BLOCK_INTERNAL_SSH=false` and cannot be re-admitted
through `SSH_ALLOWED_INTERNAL_NETWORKS` in production. No `ALL_PROXY` or other
global proxy environment setting selects a route; hosts reference saved proxies.

## Runtime capacity

| Variable | Default | Contract |
|---|---:|---|
| `MAX_SOCKET_CONNECTIONS` | `48` | Global realtime connections (one per browser tab), `1` to `252`. It must stay at least 4 below the obsolete `GUNICORN_THREADS` (default `64`), so values above `60` also need a higher `GUNICORN_THREADS` (at most `256`) |
| `MAX_SOCKET_CONNECTIONS_PER_USER` | `8` | Per-user realtime connections, `1` to `64`, at most `MAX_SOCKET_CONNECTIONS` |
| `RUNTIME_SHUTDOWN_GRACE_SECONDS` | `5` | Graceful shutdown window; supported range `1` to `30` seconds |
| `AUTOMATION_MAX_PARALLEL_HOSTS` | `4` | Hosts of one automation run that work at the same time; whole number from `1` to `16`, other values stop the start. `1` runs the hosts one after the other, as before 3.4.3. With stop on error, the first host runs alone and the others start only after it succeeded (since 3.4.4). Each host needs one SSH session of `QUOTA_SSH_SESSION_PER_USER`; while the quota is used up, further hosts wait. New in 3.4.3; see the [automation guide](Automation#several-hosts) |
| `AUTOMATION_DETACHED_STEPS` | `true` | Automation steps run as jobs on the host that survive a lost connection or a restart of WebSSH (files in `~/.local/state/webssh-jobs/`, transient systemd units where available). `false` runs every step in the SSH session, as before 3.4.3. New in 3.4.3; see the [automation guide](Automation#detached-steps) |

Exactly one WebSSH process serves a data directory. Live SSH channels and part
of the coordination state are process-local; a second server on the same
`DATA_DIR` refuses to start.

A refused realtime connection is closed with code 1013 and a message that
names the limit.

## User quotas

| Variable | Default |
|---|---:|
| `QUOTA_SSH_SESSION_GLOBAL` | `10` |
| `QUOTA_SSH_SESSION_PER_USER` | `5` |
| `QUOTA_QUICK_CONNECTION_GLOBAL` | `30` |
| `QUOTA_QUICK_CONNECTION_PER_USER` | `10` |
| `QUOTA_TRANSFER_GLOBAL` | `8` |
| `QUOTA_TRANSFER_PER_USER` | `2` |
| `QUOTA_TEMP_BYTES_GLOBAL` | `10737418240` (10 GiB) |
| `QUOTA_TEMP_BYTES_PER_USER` | `5368709120` (5 GiB) |
| `QUOTA_BACKGROUND_JOB_GLOBAL` | `4` |
| `QUOTA_BACKGROUND_JOB_PER_USER` | `1` |

`QUOTA_SSH_SESSION_GLOBAL` plus `QUOTA_BACKGROUND_JOB_GLOBAL` plus 8 (one more
each when LDAP or SMB is enabled) must not exceed 128; a larger sum stops the
start.

Quick connections are the hosts, SMB shares and local directories open in Files
without a terminal session. Their defaults were 12 and 3 up to 3.5.12; an `.env`
file copied from an older `.env.example` keeps those values until you raise them.

Connection, transfer and background-work limits form one capacity model. Before raising one, check memory, the capacity of the remote servers and the shutdown window.

## Rate limiting

| Variable | Default |
|---|---|
| `RATELIMIT_ENABLED` | `true` |
| `RATELIMIT_DEFAULT` | `200 per hour` |
| `RATELIMIT_LOGIN_LIMIT` | `5 per minute` |
| `RATELIMIT_REAUTH` | `10 per minute` |
| `SSH_CONNECT_RATELIMIT` | `10 per minute` |
| `SSH_KEY_WRITE_RATELIMIT` | `30 per minute` |
| `SSH_KEY_LIST_RATELIMIT` | `30 per minute` |
| `CONNECTION_MUTATION_RATELIMIT` | `60 per minute` |
| `COMMAND_MUTATION_RATELIMIT` | `60 per minute` |
| `SMB_CONNECT_RATELIMIT` | `5 per minute` |
| `SMB_SHARE_MUTATION_RATELIMIT` | `30 per minute` |
| `SMB_SHARE_LIST_RATELIMIT` | `60 per minute` |
| `RATELIMIT_BACKUP_CREATE` | `3 per hour` |
| `RATELIMIT_BACKUP_UPLOAD` | `5 per hour` |
| `RATELIMIT_BACKUP_DOWNLOAD` | `10 per hour` |
| `RATELIMIT_BACKUP_RESTORE` | `3 per hour` |

Rate-limit counters live in the process and reset when it restarts.

A sign-in, LDAP sign-in, registration or password-change form refused by a
limit answers `429 Too Many Requests` with a `Retry-After` header in seconds;
the page and message are unchanged. A wrong password still answers `200`.
Tools such as fail2ban or CrowdSec can match either the `429` in the reverse
proxy's access log or the audit log lines `LOGIN_FAILED` and
`RATE_LIMIT_EXCEEDED`, both of which carry `ip=`. Behind a proxy, set
`TRUSTED_PROXIES` and `TRUSTED_PROXY_CIDRS` so `ip=` is the client address,
not the proxy's.

### Sign-in protection (Admin setting)

**Settings → Administration → Authentication → Sign-in protection** holds three
values that have no environment variable. They are stored in the database,
apply immediately without a restart, require
administrator reauthentication, and each change is recorded in the security
audit log as `APPLICATION_FEATURE_CHANGED` with the old and new value: at
`WARNING` when it loosens protection (a higher value), otherwise at `INFO`.
They only take effect while `RATELIMIT_ENABLED=true`. All values sent in one
save are applied together or not at all.

| Setting | Default | Allowed |
|---|---|---|
| Attempts per username and source (per minute) | `10` | `1` to `1000` |
| Attempts per username from all sources (per minute) | `100` | `1` to `1000`, not lower than the per-source value |
| IPv6 grouping prefix length | `128` | `48` to `128` |

Source-address limits count an IPv6 client per network of the configured
prefix length and an IPv4 or IPv4-mapped IPv6 client per address. The
default `128` keeps one limit per address, as in earlier releases. A client
normally controls a whole /64 and can rotate addresses inside it; set `64` to
stop that rotation from multiplying the budget. The trade-off: every device in
one /64, for example an office or home network using SLAAC, then shares one
`RATELIMIT_LOGIN_LIMIT`.

The per-source username limit bounds failed local and LDAP password attempts
for one submitted username from one such source, so one source cannot use up
the attempts of another. The all-sources limit is a much higher ceiling per
username that only slows distributed guessing. Only failed attempts count; a
successful sign-in returns its reservation, so accounts that sign in often are
not slowed. Both are time windows, not lockouts, and apply whether or not the
account exists. A sender spread over enough sources to exceed the ceiling
(twenty sources at the default `RATELIMIT_LOGIN_LIMIT`) can still keep one
username throttled while it keeps sending. Browsers that signed in to that
username before carry a known-device cookie (`<SESSION_COOKIE_NAME>_device`,
signed, HttpOnly, 90 days) and skip the all-sources ceiling, so the owner
keeps access from known devices; new devices wait until the attack stops. See
[Authentication Overview](Authentication-Overview).

Key listings and the refresh after renaming, replacing, or deleting a key share
`SSH_KEY_LIST_RATELIMIT` per user across browser connections. Admission is checked
before the mutation; when exhausted, the change is rejected without altering the
key. Accepted changes retain their acknowledgement and updated key list. Usability
is still checked against the current key files, without caching decrypted keys.

## SSH key and live-output limits

| Variable | Default |
|---|---:|
| `SSH_KEY_MAX_RECORDS` | `100` |
| `SSH_KEY_STORE_MAX_BYTES` | `8388608` (8 MiB encrypted) |
| `SSH_OUTPUT_MAX_UNACKED_BYTES_PER_SOCKET` | `524288` (512 KiB) |
| `SSH_OUTPUT_MAX_UNACKED_EVENTS_PER_SOCKET` | `128` |
| `SSH_OUTPUT_MAX_UNACKED_EVENTS_PER_USER` | `1024` |
| `SSH_OUTPUT_MAX_UNACKED_EVENTS_GLOBAL` | `8192` |
| `SSH_OUTPUT_MAX_UNACKED_BYTES_PER_USER` | `4194304` (4 MiB) |
| `SSH_OUTPUT_MAX_UNACKED_BYTES_GLOBAL` | `33554432` (32 MiB) |
| `SSH_OUTPUT_ACK_TIMEOUT_SECONDS` | `10` seconds |
| `SSH_INPUT_MAX_BYTES` | `131072` (128 KiB per input message; supported range 4 KiB–256 KiB) |
| `SSH_INPUT_SESSION_BURST_BYTES` | `262144` (256 KiB; from `SSH_INPUT_MAX_BYTES` to 2 MiB) |
| `SSH_INPUT_SESSION_BYTES_PER_SECOND` | `262144` (256 KiB/s per terminal; 4 KiB–2 MiB) |
| `SSH_INPUT_USER_BURST_BYTES` | `524288` (512 KiB; from `SSH_INPUT_SESSION_BURST_BYTES` to 4 MiB) |
| `SSH_INPUT_USER_BYTES_PER_SECOND` | `524288` (512 KiB/s per user; 4 KiB–4 MiB) |

The key limits reject only storage growth. A pre-existing store above the byte
limit remains readable and can be renamed, deleted, or replaced with smaller
keys. Live terminal output is acknowledged by each browser. If one browser
keeps an acknowledgement budget blocked for the configured timeout, WebSSH
applies SSH backpressure and then disconnects only that browser; the underlying
SSH or persistent tmux session remains available for reconnect.

All terminals in one browser connection share the
`SSH_OUTPUT_MAX_UNACKED_EVENTS_PER_SOCKET` window, further constrained by the
budgets above; each terminal stream has its own window of 64 frames. Waiting
for a delivery slot does not itself mean that an ACK is overdue. The configured
timeout still applies to each outstanding output event. Each browser tab uses
one realtime connection for all its terminals.

## File transfers and editor limits

| Variable | Default |
|---|---:|
| `MAX_UPLOAD_SIZE` | `5368709120` (5 GiB) |
| `MAX_DOWNLOAD_SIZE` | `5368709120` (5 GiB) |
| `MAX_ZIP_DOWNLOAD_SIZE` | `5368709120` (5 GiB); also bounds host-to-host copies |
| `MAX_TRANSFER_MEMBERS` | `10000` |
| `MAX_PREVIEW_SIZE` | `512000` bytes |
| `MAX_PREVIEW_TAIL_LINES` | `10000` |
| `MAX_SUPPORTED_FILE_SIZE` | `1073741824` (1 GiB) |
| `SFTP_OPERATION_TIMEOUT` | `30` seconds |
| `SFTP_CHMOD_ENABLED` | Optional authoritative override; otherwise Settings → Administration → Features controls SFTP Unix permissions (product default `false`), requiring `lsetstat@openssh.com` v1; separate file/folder modes, optional recursive preview jobs with bounded resource use; SFTP only |
| `SFTP_MAX_PACKET_BYTES` | `1048576` (1 MiB) |
| `SFTP_MAX_HANDLE_BYTES` | `16384` (16 KiB) |
| `MAX_EDITOR_FILE_SIZE` | `5242880` (5 MiB) |
| `EDITOR_SAVE_BYTES_PER_MINUTE` | `20971520` (20 MiB per user) |
| `FILE_CONTROL_MAX_PATH_BYTES` | `4096` bytes |
| `FILE_CONTROL_BYTES_PER_MINUTE` | `2097152` (2 MiB per user, shared by file, transfer and permission requests) |
| `REMOTE_FILENAME_MAX_BYTES` | `4096` bytes |
| `REMOTE_LISTING_MAX_METADATA_BYTES` | `4194304` (4 MiB) |
| `REMOTE_LISTING_PAGE_SIZE` | `500` entries |
| `REMOTE_LISTING_SNAPSHOT_TTL_SECONDS` | `60` seconds |
| `REMOTE_LISTING_SNAPSHOT_MAX_STATES` | `32` snapshots per process |
| `REMOTE_LISTING_SNAPSHOT_MAX_PER_USER` | `4` snapshots per user |
| `CONNECTION_STORE_RECOVERY_MAX_BYTES` | `16777216` (16 MiB) |
| `CONNECTION_STORE_RECOVERY_MAX_RECORDS` | `10000` |

The transfer limits are plain numbers of bytes without an upper bound;
units such as `5G` are refused. They default to 5 GiB since 3.5.2 (100 MiB
for files and 500 MiB for folder archives before). Uploads and downloads
stream, so a higher limit does not raise WebSSH's memory use. Each uploaded
file is one HTTP request: a reverse proxy in front of WebSSH must accept
request bodies at least as large as `MAX_UPLOAD_SIZE` (nginx:
`client_max_body_size 5g;`), see
[Reverse Proxy and Subfolder Deployment](Reverse-Proxy-and-Subfolder-Deployment).
To keep the earlier limits, set `MAX_UPLOAD_SIZE=104857600`,
`MAX_DOWNLOAD_SIZE=104857600`, `MAX_ZIP_DOWNLOAD_SIZE=524288000`,
`QUOTA_TEMP_BYTES_PER_USER=536870912` and `QUOTA_TEMP_BYTES_GLOBAL=1073741824`. A folder archive
is also bounded by `QUOTA_TEMP_BYTES_PER_USER`. The start-up log names the
limits in effect in one line, `msg="transfer limits"`.

Bulk uploads and downloads are streamed over HTTP; the realtime connection carries control events and bounded editor content rather than entire files. Align proxy request-body and timeout limits with WebSSH when increasing an application limit.

Enable file permission changes under **Settings → Administration → Features**.
`SFTP_CHMOD_ENABLED` is an optional authoritative environment override, not a
required activation step. See [Unix permissions](SFTP-File-Workspace-and-Transfers#unix-permissions).

SFTP directory responses are paged. Declared protocol packet and opaque handle
size, raw entry count (including `.` and `..`), filename, longname, aggregate
metadata, and file-control budgets are enforced before data is retained or
reflected.

## Local directories

| Variable | Default |
|---|---:|
| `LOCAL_SOURCES_FILE` | unset (no local sources) |

Absolute path of a JSON file that shares directories of the WebSSH server as
file sources, read once at the start. An invalid file stops the start. The
file format, the security model and the setup for Docker, Unraid and the
native service are on [Local Directories](Local-Directories).

## Saved connection limits

| Variable | Default |
|---|---:|
| `PROFILE_MAX_RECORDS` | `500` |
| `JUMP_HOST_MAX_RECORDS` | `100` |
| `SOCKS_PROXY_MAX_RECORDS` | `100` (supported range `10`–`1000`) |
| `CONNECTION_STORE_MAX_BYTES` | `2097152` (2 MiB per store) |
| `CONNECTION_CONFIG_MAX_BYTES` | `4194304` (4 MiB combined) |
| `COMMAND_MAX_RECORDS` | `500` (supported range `10`–`2000`) |
| `COMMAND_SET_MAX_RECORDS` | `500` (supported range `10`–`2000`) |
| `COMMAND_SET_MAX_STEPS` | `64` (supported range `1`–`256`) |
| `COMMAND_OS_MAX_ENTRIES` | `16` (supported range `1`–`64`) |
| `COMMAND_STORE_MAX_BYTES` | `2097152` (2 MiB; supported range 64 KiB–8 MiB) |
| `COMMAND_CONFIG_MAX_BYTES` | `4194304` (4 MiB; from `COMMAND_STORE_MAX_BYTES` to 16 MiB) |
| `SMB_MAX_SAVED_SHARES` | `100` (supported range `1`–`1000`) |

The per-store byte limit applies separately to a user's saved hosts, jump hosts
and SOCKS5 proxies, measured as their JSON form. The combined limit counts all
three for one user;
it is not a separate allowance for each route type. The SOCKS record limit also
contributes to the minimum permitted `CONNECTION_STORE_RECOVERY_MAX_RECORDS`.

Legacy stores above a normal limit are quarantined from the browser UI.
`webssh connection-store list` and
`connection-store delete` provide a non-secret, bounded recovery path up to
the separate recovery ceilings shown above. Growth is rejected, and profile
and route/key references remain ownership checked. Recovery accepts
`--kind profiles`, `--kind jump-hosts` or `--kind socks-proxies`; route deletion remains
blocked while profiles reference the record.

## Feature switches and tmux

| Variable | Default or purpose |
|---|---|
| `TMUX_ENABLED` | Optional override of Settings → Administration → Features; product default `true` (tmux available) |
| `TMUX_DEFAULT` | Optional override of Settings → Administration → Features; product default `false` (not preselected) |
| `TMUX_SESSION_PREFIX` | `webssh`; characters other than letters, digits and `_` become `_` |
| `HOST_KEY_MANAGEMENT_ENABLED` | `true` |
| `RECOVERY_CODES_ENABLED` | `true` |
| `AUDIT_EXPORT_ENABLED` | `true` |
| `MAX_RECOVERY_JSON_SIZE` | `4096` bytes |
| `TOTP_ENABLED` | `true`; `false` is the operator kill switch for authenticator apps, see below |
| `AUTOMATION_ENABLED` | Optional override of Settings → Administration → Features; product default `false`. See [Automation](Automation) |
| `AUTOMATION_ALLOW_INSECURE_LOOPBACK` | `false`; `true` admits automation from a browser on the same machine over plain HTTP, only together with `DEBUG=true` in the homelab profile |
| `STEP_UP_MAX_AGE_SECONDS` | `300`; how long a fresh re-authentication counts for sensitive actions, `60` to `900` seconds |
| `SMB_ENABLED` | `false`; enables SMB shares in the file browser |
| `SMB_ALLOWED_TARGETS` | Comma-separated exact server host names or IP addresses SMB may connect to; empty by default and required when SMB is enabled. See [SFTP, file workspace and transfers](SFTP-File-Workspace-and-Transfers) |
| `SMB_CONNECT_TIMEOUT_SECONDS` | `10` |
| `SMB_IO_IDLE_TIMEOUT_SECONDS` | `30` |
| `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` | Path of an extra CA bundle for the outgoing TLS of OIDC and GitHub sign-in; the first one set is added to the system trust store, which stays in use |

## Passkey settings

| Variable | Purpose |
|---|---|
| `WEBAUTHN_ENABLED` | Enables Passkey registration and login |
| `WEBAUTHN_RP_ID` | Public domain only; defaults to `localhost` |
| `WEBAUTHN_RP_NAME` | Display name; defaults to `WebSSH` |
| `WEBAUTHN_ORIGIN` | Exact browser origin, including scheme and optional port |
| `MAX_WEBAUTHN_JSON_SIZE` | Request ceiling; defaults to 64 KiB |

## Audit and backup

| Variable | Default |
|---|---:|
| `AUDIT_LOG_MAX_BYTES` | `10485760` |
| `AUDIT_LOG_BACKUP_COUNT` | `5` |
| `BACKUP_UPLOAD_MAX_SIZE` | `1073741824` |
| `BACKUP_OPERATION_TIMEOUT` | `1800` |
| `BACKUP_DOWNLOAD_TTL` | `600` |
| `BACKUP_MAX_MEMBERS` | `10000` |
| `BACKUP_MAX_FILE_SIZE` | `1073741824` |
| `BACKUP_MAX_TOTAL_SIZE` | `10737418240` |
| `BACKUP_MAX_COMPRESSION_RATIO` | `200` |
| `BACKUP_MAX_MANIFEST_SIZE` | `10485760` |
| `BACKUP_TEMP_DIR` | System temporary directory under `webssh-backup-operations` |

Audit export scans at most 50,000 records and declares truncation in response metadata. Backup safety limits also cap archive member count, individual size, total size, compression ratio, and manifest size.

`BACKUP_TEMP_DIR` must be outside `DATA_DIR`, also when either is named
through a symbolic link or a bind mount. It holds the archives of online
backups until they are downloaded and is the fallback location of CLI backups,
of the `legacy purge` backup and of the recovery archive of `rotate-secret-key`;
keep it on a persistent volume, as the supplied Compose files do with
`/app/recovery`. The rollback state of a restore lives in `DATA_DIR`. The directory
should belong to the service user; when it belongs to another user, the start
logs a warning and goes on.

## Variables without effect in 3.4

These were settings of 3.3. WebSSH accepts them, checks their values as 3.3
did, so a way back still starts, and names them in a startup warning:

| Variable | Note |
|---|---|
| `GUNICORN_THREADS`, `BACKGROUND_WORKERS` | the server has no thread pools; `GUNICORN_THREADS` must still lie between `8` and `256` and at least 4 above `MAX_SOCKET_CONNECTIONS` |
| `RATELIMIT_STORAGE_URL` | rate limits are kept in the process; `memory://` is accepted without a warning |
| `TRANSFER_TEMP_DIR` | folder archives are streamed without a temporary file |
| `BACKUP_RECOVERY_DURABLE` | online restore no longer needs it |
| `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE` | runtime settings of the 3.3 image |

Values that 3.3 parsed in a surprising way keep their 3.3 meaning and also log
a warning, for example `yes` or `1` for a boolean (read as false) or `" *"` in
`CORS_ORIGINS` (not a wildcard). Read the startup log after an upgrade.

## OIDC, GitHub, LDAP, Passkeys, and Tailscale

Identity-provider variables are grouped in their dedicated pages:

- [LDAP and Active Directory](LDAP-and-Active-Directory)
- [OpenID Connect](OpenID-Connect)
- [GitHub Authentication](GitHub-Authentication)
- [Passkeys and Recovery Codes](Passkeys-and-Recovery-Codes)
- [Tailscale SSH](Tailscale-SSH)

All optional identity providers are disabled until explicitly configured. GitHub is the exception to the environment-variable model: its complete configuration and encrypted client secret are managed in the Admin Panel, so no Compose or `.env` entries are required. Do not place bind passwords, OIDC client secrets, or other reusable credentials directly in Compose YAML committed to source control.

## Validate effective configuration

Render the merged Compose configuration before deployment:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  config
```

Add `-f docker-compose.ldap.yml` when LDAP is enabled. Confirm the effective bind address, origins, cookie mode, registration state, proxy trust, volumes, and secret files before starting the service.

At start, WebSSH logs every setting that needs attention as a `WARN`
configuration line. The values the homelab profile sets on purpose (the
wildcard `CORS_ORIGINS`, `SESSION_COOKIE_SECURE=false` and internal SSH
targets) share one `INFO` line, `homelab profile`, with the individual
messages in its `details`. An unset `ALLOWED_HOSTS` is not a choice of the
profile: the same line names it under `not_set`, and its detail says how to
turn on the DNS rebinding protection. A loaded or generated
`SECRET_KEY` is logged at `INFO`, and the data state is logged with its
meaning, for example `state=S0 meaning="new data directory"`. In the
production profile each of these stays a warning or stops the start.


## Runtime settings and existing Compose files

Manage file permission changes, server operations, tmux availability and the
initial tmux selection under **Settings → Administration → Features**.
Sensitive changes require administrator reauthentication and are audited.

For `SFTP_CHMOD_ENABLED`, `SERVER_OPERATIONS_ENABLED`, `TMUX_ENABLED` and
`TMUX_DEFAULT`, priority is: explicitly supplied environment value, saved Admin
setting, product default. Both explicit `true` and explicit `false` lock the UI;
an empty value counts as not supplied.
Compose/environment includes variables passed by Docker, a shell or the
application's `.env`; the application cannot identify which file supplied them.
Settings shows the key, effective value, stored value and source. Edit or remove
the variable and recreate the container to release the lock. Existing sessions
remain open; reload clients and reconnect SFTP after changing capabilities.

Until an administrator changes a switch, its stored value follows the last
explicit environment value, so removing the variable keeps the behavior the
operator set last. An administrator's own choice is retained under an override
and becomes effective again when that override is removed. Without the variable,
an administrator can enable the feature in the web interface; set it explicitly
to `false` to keep it off. Older Compose files do not need replacing.
Server actions and chmod are off by default; tmux is available by default and
never preselected, matching every Compose file shipped before 3.0.
Disabling server operations prevents new actions without undoing commands already
sent to a server. Remote account privileges are never expanded by these switches.

`AUTOMATION_ENABLED` follows the same rule, applied at every start. When its
effective value differs from the one of the previous start, every schedule
approval is revoked, so schedules approved before an environment disable need
a new approval after a later re-enable. For `REGISTRATION_ENABLED` and the
switch in Administration the later change wins, and the
production profile always prohibits public self-registration. Password storage
remains an Admin policy. Authentication features retain their separate deployment-capability,
readiness and Admin-activation checks: allowing a capability does not enroll users
or bypass provider, HTTPS, origin, RP-ID or recovery checks. Networking, identity
provider trust, secrets, resource ceilings, mounts and backup recovery paths remain
deployment configuration. Audit retention is already managed in Administration.

**Herdr** in Administration → Features enables the optional
[Herdr integration](Herdr-Integration)
for all users. It is off by default, has no environment variable and requires
administrator reauthentication. Each saved host opts in separately. Disabling
it stops further Herdr status requests and Herdr session starts without
disconnecting established sessions; saved host options are retained.

**X-ray view** in Administration → Integrations lets users read which domains,
web servers, containers and volumes a connected server has and how they hang
together. It is on by default and has no environment variable; changing it
requires administrator reauthentication. See [X-ray View](X-ray-View).

**Require post-quantum key exchange** in Administration → SSH security offers
only the hybrid `mlkem768x25519-sha256` key exchange on every SSH connection
and refuses servers without it. It is off by default, has no environment
variable and requires administrator reauthentication; turning it off again is
audited as a warning. A saved host can require it on its own. See
[Key exchange and post-quantum protection](SSH-Connections-and-Host-Keys#require-the-post-quantum-key-exchange).

**Allow users to share hosts** in Administration → SSH security → Host sharing
lets accounts open saved hosts of each other. It is off by default, has no
environment variable and requires administrator reauthentication; turning it on
is audited as a warning, and turning it off closes the sessions opened through
shares. See [Shared Hosts](Shared-Hosts).

Signed-in users see links to support WebSSH development in the account menu
and the Settings side panel. **Project support links** in Administration →
Features hides them for all users; the links load nothing from external
sites until a user follows one.

TOTP capability is available by default in 3.0; Admin activation remains off
until explicitly enabled. `TOTP_ENABLED=false` is the optional operator kill
switch. Existing enrolled users and saved activation choices are retained.


### Existing deployments and new installations

Updating an existing deployment's image through `latest` does not replace its
Compose file. Keep that file and its custom values. With an old Compose that
sets `TMUX_ENABLED=true`, version 3.0 continues to use `true`. Administration
shows Compose/environment as the authoritative source, the exact variable,
the effective value and the saved Admin value. The switch remains locked while
the override exists. The first 3.0 start saves the supplied value if no Admin
value exists; subsequent image updates do not replace saved Admin choices.
This behavior also applies to `TMUX_DEFAULT`, file permissions and server actions.

The current example Compose is for new installations. It leaves the runtime
feature overrides commented out so administrators can manage them immediately
in Administration → Features. Product defaults apply until an Admin value
is saved: tmux available but not preselected; file permissions and server
operations off. The defaults match the previous example Compose, so replacing
an old Compose file does not change tmux behavior. The table shows every
upgrade path from 2.x:

| Switch | New installation (new Compose) | Existing, old Compose unchanged | Existing, new Compose before the first 3.0 start | Existing, new Compose after the first 3.0 start |
|---|---|---|---|---|
| tmux available | on, editable | on, locked by Compose | on (default), editable | on (stored), editable |
| tmux preselected | off, editable | off, locked by Compose | off (default), editable | off (stored), editable |
| File permissions | off, editable | as in the Compose; locked if set | off (default) | as before (stored), editable |
| Server operations | off, editable | as in the Compose; locked if set | off (default) | as before (stored), editable |
| Registration | off, editable | as in 2.x, editable | as in 2.x, editable | as in 2.x, editable |
| Automation | off, editable | off, editable | off, editable | off, editable |

Behavior is identical to 2.x in every column, with one exception: if file
permissions or server operations were explicitly enabled in the old Compose
and that file is replaced before the first 3.0 start, the value cannot be
recovered and the feature is off. Carry those lines over, or enable the
features in Administration after the upgrade.
Network, authentication and other advanced deployment examples remain present.

Moving an existing deployment to Admin-managed settings is optional: start 3.0
with its original Compose, inspect the saved values, then remove only the
corresponding environment entries and recreate the container. The saved values
become effective. The rest of the deployment file stays intact.

Do not replace a customized old Compose with a new-installation template during
an image upgrade. Removed historical environment values cannot be reconstructed
if version 3.0 has never seen them. If a saved Admin value differs from the
current override, inspect it before removing the override.
