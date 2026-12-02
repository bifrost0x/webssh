# Install in LXC, Incus or Proxmox

Docker stays the recommended way to run WebSSH
([Docker and Docker Compose](Docker-and-Docker-Compose)). Where Docker is not
an option, for example in an unprivileged LXC, Incus or Proxmox container,
WebSSH runs as a native systemd service: it is a single static Go program
without runtime dependencies. On Unraid use the template instead
([Install on Unraid](Install-on-Unraid)).

| Way | When | What you maintain |
|---|---|---|
| [A: native service](#a-native-service) | the container runs systemd, Docker is not wanted or not possible | the binary, the unit file and the environment file |
| [B: Docker in the container](#b-docker-in-an-unprivileged-container) | Docker is acceptable inside the container | the Compose files, as on any Docker host |

Both ways keep all data in one directory and run exactly one WebSSH process
per data directory.

## A: native service

Release archives exist from 3.5.0 on, for Linux on `amd64` and `arm64`:
`webssh-<version>-linux-<arch>.tar.gz` with the binary and the license files,
and `SHA256SUMS`. The binaries are reproducible from the tagged source with
`scripts/build-release-binaries.sh <version>`.

The service file `deploy/systemd/webssh.service` runs WebSSH as the system
account `webssh` in a systemd sandbox: no capabilities, a read-only system,
no access to home directories, its own `/tmp`, no devices, a system call
filter and write access only to `/var/lib/webssh` (`DATA_DIR`) and
`/var/lib/webssh-recovery` (`BACKUP_TEMP_DIR`). CI installs the release build
exactly as below in a container with systemd and checks sign-in, SSH, SFTP,
restart and stop under this sandbox.

### Container settings

The sandbox uses mount namespaces. In an unprivileged container they need
nesting:

| Platform | Setting |
|---|---|
| Proxmox VE | `pct set <id> --features nesting=1` (the default for new unprivileged containers created in the web interface) |
| Incus | `incus config set <name> security.nesting=true` |
| LXC | `lxc.include = /usr/share/lxc/config/nesting.conf` in the container's configuration |

Without nesting the service can fail to start; the journal then shows
`status=226/NAMESPACE`.

### Install

Run as root in the container. Set the version and the architecture
(`amd64` or `arm64`, `dpkg --print-architecture` shows it):

```bash
VERSION=3.5.0
ARCH=amd64
cd /tmp
curl -fLO "https://github.com/bifrost0x/webssh/releases/download/v$VERSION/webssh-$VERSION-linux-$ARCH.tar.gz"
curl -fLO "https://github.com/bifrost0x/webssh/releases/download/v$VERSION/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
```

`sha256sum` must print `OK` for the archive. The archives carry a GitHub
build provenance attestation; with the GitHub CLI, on any machine, check
that the archive was built by the release workflow of this repository:

```bash
gh attestation verify "webssh-$VERSION-linux-$ARCH.tar.gz" -R bifrost0x/webssh
```

Install the binary, the account, the settings and the service. The unit
file comes from the source of the same version:

```bash
tar -xzf "webssh-$VERSION-linux-$ARCH.tar.gz"
install -m 0755 "webssh-$VERSION-linux-$ARCH/webssh" /usr/local/bin/webssh
webssh version

useradd --system --user-group --home-dir /var/lib/webssh --no-create-home \
  --shell /usr/sbin/nologin webssh

base="https://raw.githubusercontent.com/bifrost0x/webssh/v$VERSION/deploy/systemd"
curl -fsSL -o webssh.service "$base/webssh.service"
curl -fsSL -o webssh.env.example "$base/webssh.env.example"
install -d -m 0755 /etc/webssh
install -m 0600 webssh.env.example /etc/webssh/webssh.env
install -m 0644 webssh.service /etc/systemd/system/webssh.service
```

Edit `/etc/webssh/webssh.env`: at least `CORS_ORIGINS` and `ALLOWED_HOSTS`
with your public HTTPS address, and `SSH_ALLOWED_INTERNAL_NETWORKS` with the
private networks of the hosts WebSSH may reach. The file uses the production
profile and listens on `127.0.0.1:5000` for a reverse proxy in the same
container; every setting is described in the
[Configuration Reference](Configuration-Reference). Leave `SECRET_KEY`
unset: the first start creates `/var/lib/webssh/secret_key` with mode `0600`
for the `webssh` account.

```bash
systemctl daemon-reload
systemctl enable --now webssh
webssh healthcheck && echo ready
journalctl -u webssh -n 20
```

The server does not report readiness to systemd, so `systemctl start`
returns once the process runs; `webssh healthcheck` (or
`curl -fsS http://127.0.0.1:5000/ready`) answers whether it serves. A
monitoring system can use either.

### First administrator and other commands

Commands such as `create-admin` must run as the `webssh` account with the
same settings as the service. `systemd-run` does both:

```bash
systemd-run --pty --wait --collect --quiet -p User=webssh -p Group=webssh \
  -p UMask=0077 -p EnvironmentFile=/etc/webssh/webssh.env \
  /usr/local/bin/webssh create-admin --username admin
```

Use the same prefix for `reset-password`, `backup` and the other commands of
`webssh help`
([commands](Docker-and-Docker-Compose#commands-in-the-container)).
Commands marked "stopped" there need `systemctl stop webssh` first. Never
run them as root: files that root creates in `/var/lib/webssh` belong to
root, and the service cannot use them.

### Reverse proxy

Terminate HTTPS in a reverse proxy and forward to `127.0.0.1:5000`, with the
WebSocket upgrade, as in
[Reverse Proxy and Subfolder Deployment](Reverse-Proxy-and-Subfolder-Deployment).
The environment file trusts one proxy at `127.0.0.1`
(`TRUSTED_PROXIES=1`, `TRUSTED_PROXY_CIDRS=127.0.0.1/32`). If the proxy runs
elsewhere, set `HOST` to the container's address, `TRUSTED_PROXY_CIDRS` to
the proxy's address and allow only the proxy to connect, for example with
the firewall of Proxmox or Incus.

### Update

Read the release notes first, then take a backup (below). Keep the running
binary for the way back:

```bash
VERSION=3.5.1   # the new version
# download and check the archive as under Install
tar -xzf "webssh-$VERSION-linux-$ARCH.tar.gz"
cp /usr/local/bin/webssh /usr/local/bin/webssh.previous
systemctl stop webssh
install -m 0755 "webssh-$VERSION-linux-$ARCH/webssh" /usr/local/bin/webssh
systemctl start webssh
webssh healthcheck && webssh version
```

When the release notes mention a changed unit or environment file, compare
yours with the files of the new version before the start; local changes
belong in a drop-in (below), which an update leaves alone.

### Way back

The release notes say whether the previous version starts on the data of
the new one. If it does:

```bash
systemctl stop webssh
install -m 0755 /usr/local/bin/webssh.previous /usr/local/bin/webssh
systemctl start webssh
```

Otherwise restore the backup taken before the update with the previous
binary. Versions before 3.5.0 have no release archives; build one from its
tag with `scripts/build-release-binaries.sh <version>`
([Installation from Source](Installation-from-Source)).

### Backup

`/var/lib/webssh` holds the database, the keys and the generated
`secret_key`; `/var/lib/webssh-recovery` holds backup archives. An offline
backup with the program:

```bash
systemctl stop webssh
systemd-run --pipe --wait --collect --quiet -p User=webssh -p Group=webssh \
  -p UMask=0077 -p EnvironmentFile=/etc/webssh/webssh.env \
  /usr/local/bin/webssh backup create --confirm-offline
systemctl start webssh
```

It prints the path of the archive below `/var/lib/webssh-recovery`. Copy
archives off the container and store them encrypted: they contain the
`secret_key` unless `--without-secret-key` is given. Backups of the whole
container (Proxmox `vzdump`, Incus snapshots) or a copy of both directories,
taken while the service is stopped, work as well; restore them with the
owner `webssh` (`tar --numeric-owner`, or `chown -R webssh:webssh`). See
[Backup, Restore and Secret Rotation](Backup-Restore-and-Secret-Rotation).

### Adjusting the sandbox

Change the unit with a drop-in, `systemctl edit webssh`, never in the file
itself. What WebSSH needs is allowed; these cases need an addition:

| Case | Drop-in |
|---|---|
| `DATA_DIR` on another mounted file system, e.g. `/srv/webssh` | `ReadWritePaths=/srv/webssh` and `Environment=DATA_DIR=/srv/webssh`, also in `webssh.env`; the directory belongs to `webssh` with mode `0700` |
| A port below 1024 without a proxy | `AmbientCapabilities=CAP_NET_BIND_SERVICE` and `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` |
| A memory limit for the service | `MemoryMax=1G`; WebSSH sets its Go memory limit below it |
| LDAP secrets | none: create `/etc/webssh/ldap` with owner `webssh` and mode `0700`, run `webssh ldap-secret --secret-dir /etc/webssh/ldap …` with the `systemd-run` prefix, and set `LDAP_BIND_PASSWORD_FILE=/etc/webssh/ldap/ldap_bind_password` and `LDAP_CA_FILE=/etc/webssh/ldap/ldap_ca.pem` in `webssh.env` |
| An own CA bundle | none, as long as it is outside `/home` and `/root`: `SSL_CERT_FILE=/path/bundle.pem` in `webssh.env` |

[Tailscale SSH](Tailscale-SSH) needs no change: the route checks of the
tailnet rule use netlink sockets, which the unit allows.
`systemd-analyze security webssh` rates the supplied unit; CI keeps it at
1.5 or lower.

### Remove

```bash
systemctl disable --now webssh
rm /etc/systemd/system/webssh.service /usr/local/bin/webssh
systemctl daemon-reload
```

`/var/lib/webssh`, `/var/lib/webssh-recovery`, `/etc/webssh` and the account
`webssh` stay until you remove them yourself.

## B: Docker in an unprivileged container

Docker inside an unprivileged container needs the container features for
nested containers:

| Platform | Setting |
|---|---|
| Proxmox VE | `pct set <id> --features nesting=1,keyctl=1` |
| Incus | `incus config set <name> security.nesting=true security.syscalls.intercept.mknod=true security.syscalls.intercept.setxattr=true` |

Then install Docker in the container and follow
[Docker and Docker Compose](Docker-and-Docker-Compose) and, for HTTPS,
[Production Deployment](Production-Deployment). The data lives in the
Docker volumes inside the container; back it up as described there or with
the whole container.

## Continue

- [Production Deployment](Production-Deployment)
- [Configuration Reference](Configuration-Reference)
- [Health Checks and Troubleshooting](Health-Checks-and-Troubleshooting)
