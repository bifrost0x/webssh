# Production Deployment

Use this profile for an Internet-facing or otherwise untrusted multi-user
deployment. WebSSH treats production settings as a validated security contract:
unsafe combinations stop startup instead of merely logging warnings.

## Architecture

A recommended deployment has these boundaries:

```text
Browser --HTTPS--> trusted reverse proxy --private HTTP--> WebSSH
                                                    |
                                                    +--SSH/SFTP--> targets
```

Only the trusted reverse proxy should reach WebSSH's backend port. Protect the
Docker host, data volume, logs, and backups as privileged infrastructure.

## Requirements

- Docker Compose 2.24.4 or newer. The production overlay uses `!override` to
  replace the homelab port binding.
- A public DNS name and trusted TLS certificate.
- A reverse proxy that supports WebSocket upgrade.
- A persistent `/app/data` volume.
- A recorded backup and rollback image before updates.

## Deploy with the production overlay

```bash
curl -O https://raw.githubusercontent.com/bifrost0x/webssh/main/docker-compose.yml
curl -O https://raw.githubusercontent.com/bifrost0x/webssh/main/docker-compose.production.yml

export WEBSSH_ORIGIN=https://ssh.example.com

docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  config

docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  up -d
```

The overlay binds WebSSH to `127.0.0.1:5000` by default. A reverse proxy on the
same host can use that address. For a containerized proxy, remove public port
publishing and connect both services to a private Docker network.

Updating the production overlay does not impose new filesystem, task or
memory limits, replace a custom runtime directory or add temporary mounts.
Existing custom limits and mounts remain operator-controlled, and updating the
image alone does not change Compose settings. Use all Compose files from the
same release or commit.

## Optional container restrictions

Append `-f docker-compose.hardened.yml` after the production overlay to
explicitly select a read-only root filesystem, dropped Linux capabilities,
`no-new-privileges`, a bounded `/tmp` tmpfs and memory and task ceilings:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  -f docker-compose.hardened.yml \
  config

docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  -f docker-compose.hardened.yml \
  up -d
```

This is an explicit deployment choice. Check custom entrypoints and write
paths, custom mounts, the runtime UID/GID and workload capacity first, and
test older or derived images before applying the restrictions. The overlay does
not replace the production HTTPS and authentication settings.

The image runs as UID/GID 1000. The program under `/app` belongs to root and is
read-only for that user in every profile. With the restrictions enabled, the
writable locations are:

| Path | Purpose | Lifetime |
| --- | --- | --- |
| `/app/data` | Database, generated secret, user files, application temporary files and the archives of `backup create` and `rotate-secret-key` (`backups/`) | Persistent data volume |
| `/app/recovery` | `BACKUP_TEMP_DIR`: online backup archives until they are downloaded, and the archives of offline commands while `/app/data/backups` cannot be used | Persistent recovery volume |
| `/tmp` | General temporary files | tmpfs, cleared on container recreation |

The tmpfs mount disables execution, device nodes and set-user-ID behavior.
Keep the data and recovery volumes writable by the effective container user.
For a custom `user:` setting, provision matching ownership on both volumes;
WebSSH does not change the ownership of existing data. Docker seeds a new,
empty named volume from the image when the container is created, so create the
service first, then change the ownership of both volumes recursively before the
first start. The image ships a placeholder in `/app/recovery`, so the
provisioned ownership survives container recreation. Docker never copies into
a volume that already has content: a recovery volume created by an older image
and never started is still empty, so change its ownership once more after
updating the image.

| Compose variable | Default | Purpose |
| --- | --- | --- |
| `WEBSSH_PIDS_LIMIT` | `512` | Maximum tasks, including processes and threads |
| `WEBSSH_MEMORY_LIMIT` | `2g` | Container memory ceiling, including tmpfs usage |
| `WEBSSH_TMPFS_SIZE` | `128m` | `/tmp` capacity shared by temporary operations |

Set these in the Compose environment or `.env`, inspect `docker compose config`
with the complete file list, then recreate the service. For example,
`WEBSSH_TMPFS_SIZE=1g` expands `/tmp`; raise the memory limit with it. Folder
downloads and normal HTTP uploads stream to their destination and need no
space in `/tmp`; backup construction uses `BACKUP_TEMP_DIR`. Custom write paths
outside the documented volumes need their own writable mount. Do not put the
recovery volume on tmpfs.

SSH connections, background work, transfers and tmpfs contents consume
resources. Monitor memory, OOM events and task counts before raising
application concurrency; the ceilings are not a load-tested concurrency
guarantee. The 40-second stop grace period lets the bounded application
shutdown finish.

With LDAP, keep the order base, LDAP, production and then hardened. The LDAP
secrets are a separate read-only mount at `/run/webssh-auth`; only the
explicitly invoked `ldap-tools` helper writes them, and the limits apply to the
WebSSH service only. A Tailscale sidecar keeps its TUN device and networking
capabilities in its own service; see [Tailscale SSH](Tailscale-SSH).

Every release image is started and checked under these restrictions; see
[Development and Testing](Development-and-Testing). These are functional smoke
tests, not proof for every custom image or workload.

## Create the administrator

Browser bootstrap and public registration are disabled in production. Create
or promote an administrator from the trusted host:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  exec webssh \
  /app/webssh create-admin --username admin
```

For non-interactive automation, use `--password-file` with a private regular,
non-symlink file mounted into the container. The command removes one trailing
newline and never prints the password.

## Enforced production settings

The supplied overlay configures:

```yaml
DEPLOYMENT_PROFILE: production
CORS_ORIGINS: ${WEBSSH_ORIGIN}
ALLOW_CORS_WILDCARD: "false"
SESSION_COOKIE_SECURE: "true"
REGISTRATION_ENABLED: "False"
BOOTSTRAP_REGISTRATION_ENABLED: "false"
BLOCK_INTERNAL_SSH: "true"
TRUSTED_PROXIES: ${TRUSTED_PROXIES:-1}
```

Production startup rejects:

- debug mode;
- wildcard or missing browser origins;
- insecure browser cookies;
- browser bootstrap or open registration;
- disabled internal-target blocking;
- an unspecified proxy trust boundary.

Set `TRUSTED_PROXIES=0` explicitly only when WebSSH accepts no proxy headers.
When the value is non-zero, a client that can bypass the proxy may spoof
forwarded information, so restrict the backend network path.

With a non-zero value also set `TRUSTED_PROXY_CIDRS` to the address or network
of the proxy, for example `TRUSTED_PROXY_CIDRS=172.18.0.10/32`. WebSSH then
accepts forwarded headers only from that peer; without it, it trusts the
forwarded headers of every direct client and warns at every start.

Also set `ALLOWED_HOSTS` to the public name, for example
`ALLOWED_HOSTS=ssh.example.com`. Requests for any other host name then get
`421 Misdirected Request` before sign-in, which stops DNS rebinding. The
overlay does not set it; unset, every name is served and the start logs a hint.
See [Configuration Reference](Configuration-Reference#browser-origin-proxy-and-cookies).

## Reverse proxy checklist

The proxy must:

- terminate HTTPS;
- preserve the public `Host` header;
- set `X-Forwarded-Host` itself when `ALLOWED_HOSTS` is used, instead of
  passing on the client's header;
- forward `X-Forwarded-Proto`;
- forward the client address through the expected number of trusted layers;
- support WebSocket `Upgrade` and `Connection` headers;
- avoid exposing the plain backend to clients.

See [Reverse Proxy and Subfolder Deployment](Reverse-Proxy-and-Subfolder-Deployment)
for nginx, Traefik, and Caddy examples.

## Identity options

If an identity provider fails, you recover access through a local account.

- Keep at least one local administrator with tested recovery material.
- OIDC requires explicit stable `(issuer, subject)` linking; it never trusts
  email alone.
- LDAP/Active Directory requires explicit stable identity linking; linked users
  are non-admin and cannot fall back to local passwords or alternative factors.
- Passkeys require the exact public RP ID and HTTPS origin.

Enable optional identity only after the base local-admin deployment works.

## Target-network policy

Production enables `BLOCK_INTERNAL_SSH=true`, blocking loopback, link-local,
private, and reserved targets after DNS resolution. This reduces the risk that
untrusted users use WebSSH as an SSRF or internal network pivot.

If the real use case requires private targets, keep the flag enabled and list
the required networks in `SSH_ALLOWED_INTERNAL_NETWORKS`, for example
`10.20.0.0/16,fd00:20::/64`. The production profile accepts this list; entries
must lie inside the RFC 1918, shared-address (`100.64.0.0/10`) or unique-local
IPv6 (`fc00::/7`) ranges. Loopback, link-local, multicast and reserved targets
remain blocked, and each admitted connection is audited. Keep the networks as
narrow as the managed hosts allow, restrict who can sign in, and document the
exception for review.

## Capacity contract

Run exactly one WebSSH process per data directory. Defaults are:

- `MAX_SOCKET_CONNECTIONS=48` realtime connections, one per browser tab;
- `MAX_SOCKET_CONNECTIONS_PER_USER=8`;
- `QUOTA_SSH_SESSION_GLOBAL=10` and `QUOTA_SSH_SESSION_PER_USER=5` SSH sessions.

Two accounts with five sessions each lock everyone else out of new SSH
sessions; raise the quotas for more users. `QUOTA_SSH_SESSION_GLOBAL` plus
`QUOTA_BACKGROUND_JOB_GLOBAL` plus 8 (one more each with LDAP or SMB) must not
exceed 128, or the start stops. Enabling LDAP adds a periodic revalidation job.
Raising `MAX_SOCKET_CONNECTIONS` above 60 also needs a higher
`GUNICORN_THREADS`, see [Configuration Reference](Configuration-Reference#runtime-capacity).

## Operational checks

After deployment:

```bash
curl -fsS https://ssh.example.com/health
curl -fsS https://ssh.example.com/ready
docker compose ps
docker compose logs --tail=200 webssh
```

Verify:

1. HTTPS redirects and certificate validation.
2. Secure cookies in the browser.
3. The registration page is unavailable.
4. Administrator login and recovery.
5. A direct SSH connection and host-key trust.
6. SFTP listing and a small transfer.
7. Graceful container restart and readiness recovery.

## Before every upgrade

- Create and download a verified backup.
- Record the deployed immutable image digest.
- Review release notes and persistent-data compatibility.
- Keep the previous image available.
- Confirm that the restart policy is `unless-stopped` or an equivalent managed
  restart policy.

## Related pages

- [Security Model and Hardening](Security-Model-and-Hardening)
- [Backup, Restore and Secret Rotation](Backup-Restore-and-Secret-Rotation)
- [Health Checks and Troubleshooting](Health-Checks-and-Troubleshooting)
