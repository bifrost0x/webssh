# Installation from Source

WebSSH is a single Go program. Building it from source gives the same
binary the container runs, for operators who do not use containers and for
development. The supported source platform is Linux on `amd64` or `arm64`.
The container image remains the simplest deployment: it supplies a
non-root runtime, the persisted secret and a health check. To run WebSSH
without Docker, use the release binaries and the systemd unit described in
[Install in LXC, Incus or Proxmox](Install-in-LXC-Incus-Proxmox); they
need no build.

## Requirements

- Linux on `amd64` or `arm64`.
- Go at the version named by the `go` line in `go.mod`. With an older Go
  installed, `go` downloads the required toolchain itself unless
  `GOTOOLCHAIN=local` is set.
- Git.
- No C compiler: the build uses `CGO_ENABLED=0`.
- Node.js only when updating or testing frontend assets. It is not needed
  to build or run WebSSH.

## Build

```bash
git clone https://github.com/bifrost0x/webssh.git
cd webssh
scripts/stage-webassets.sh
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X github.com/bifrost0x/webssh/internal/buildinfo.version=$(git describe --tags --always | sed 's/^v//') -X github.com/bifrost0x/webssh/internal/buildinfo.revision=$(git rev-parse HEAD)" \
  -o webssh ./cmd/webssh
./webssh version
```

`scripts/stage-webassets.sh` copies `static/` into
`internal/httpapi/webassets/`, which the binary embeds. Run it again after
every change below `static/`. Without the `-ldflags` values the binary
reports the version `dev`.

To build for the other architecture, set `GOARCH=arm64` or
`GOARCH=amd64`; the result runs on any Linux of that architecture.

## Development start

```bash
export DEBUG=True
export DATA_DIR="$PWD/data"
./webssh serve
```

Open `http://127.0.0.1:5000`. With `DEBUG=True` WebSSH uses a temporary
`SECRET_KEY` when none is configured, so sign-ins and sealed data do not
survive a restart; never use it outside development.

`go run -tags devfs ./cmd/webssh serve` reads `static/` directly instead of
the embedded copy, so frontend changes show after a page reload.

## Production start without a container

Outside the container the defaults are the same as inside it, apart from
the listen address:

- `serve` listens on `HOST` and `PORT`, by default `127.0.0.1:5000`.
  `--bind host:port` overrides both. The image passes `--bind 0.0.0.0:5000`.
- `DATA_DIR` defaults to `/app/data`. Set an absolute directory owned by the
  service account.

```bash
export DATA_DIR=/var/lib/webssh
export DEPLOYMENT_PROFILE=production
export CORS_ORIGINS=https://ssh.example.com
export SESSION_COOKIE_SECURE=true
export REGISTRATION_ENABLED=False
export BOOTSTRAP_REGISTRATION_ENABLED=false
export BLOCK_INTERNAL_SSH=true
export TRUSTED_PROXIES=1
export TRUSTED_PROXY_CIDRS=127.0.0.1/32

./webssh serve --bind 127.0.0.1:5000
```

Run exactly one server per `DATA_DIR`; a second one refuses to start
because of the lock in `DATA_DIR/go/webssh.lock`. Terminate TLS at a
trusted reverse proxy; the bind address, `TRUSTED_PROXIES` and
`TRUSTED_PROXY_CIDRS` must match the real network boundary. Keep the
process under a supervisor that restarts it, and stop it with SIGTERM: the
server stops accepting work, reports not ready and finishes within
`RUNTIME_SHUTDOWN_GRACE_SECONDS` (5 by default, at most 30); a second signal
ends it at once. `deploy/systemd/webssh.service` is such a supervisor, with
a dedicated account and a sandbox; its use is described in
[Install in LXC, Incus or Proxmox](Install-in-LXC-Incus-Proxmox).

The first administrator comes from the command line:

```bash
./webssh create-admin --username admin
```

All other commands are listed by `./webssh help` and in
[Docker and Docker Compose](Docker-and-Docker-Compose#commands-in-the-container).

## Persistent data

`DATA_DIR` holds the database (`go/webssh.db`), the key material, the
generated `secret_key`, host trust, logs and temporary working
directories. WebSSH creates `DATA_DIR`, `logs/` and `keys/` with mode
`0700` and the database and key files with `0600`; it refuses to start when
key files are readable by others. Back it up with `webssh backup create` or
as a whole directory while the server is stopped. See
[Data Storage and Persistence](Data-Storage-and-Persistence).

## Moving a 3.x source installation to the native binary

Releases 3.0 to 3.3 ran from a Git checkout with a Python virtual
environment under Gunicorn. 3.4 and later are one binary; the release
archive brings a systemd unit with a sandbox. The first start migrates the
3.x data in place and leaves it readable for the way back, as described in
[Upgrading from 3.3](Upgrading-from-3.3). The move was tested from 3.0.0 to
3.5.0 in an unprivileged Incus container.

### Before you start

1. Stop the old service and disable it, so it cannot start again on the
   same data: `systemctl disable --now <old unit>`.
2. Note where the old installation took `SECRET_KEY` from: the unit, an
   `EnvironmentFile`, or the `.env` file in the checkout. The binary does not
   read the checkout's `.env`; it needs the same value in
   `/etc/webssh/webssh.env`. Without it the first start creates a new
   `DATA_DIR/secret_key` and stops with `secret_key_mismatch`.
3. Copy the old unit and environment file aside, for example to
   `/root/webssh-3.x/`. The install below writes
   `/etc/webssh/webssh.env` and `/etc/systemd/system/webssh.service` and
   replaces files of the same name.
4. Note `DATA_DIR` (a checkout without the variable used `./data` next to
   the code) and the account the old service ran as.
5. Back up `DATA_DIR` while the service is stopped.

### Install

Install the binary, the account, the environment file and the unit as in
[Install in LXC, Incus or Proxmox](Install-in-LXC-Incus-Proxmox#install)
(`useradd` reports an existing `webssh` account; that is fine). Then in
`/etc/webssh/webssh.env`:

- set `SECRET_KEY=` to the value of the old installation;
- take over your settings (`CORS_ORIGINS`, `SSH_ALLOWED_INTERNAL_NETWORKS`,
  `TRUSTED_PROXIES` and so on) and add `ALLOWED_HOSTS` and
  `TRUSTED_PROXY_CIDRS`;
- leave out `GUNICORN_THREADS` and `BACKGROUND_WORKERS`: they have no
  meaning any more and only cause a warning. `RATELIMIT_STORAGE_URL` and
  `TRANSFER_TEMP_DIR` have no effect. The Gunicorn options of the old unit
  (`--threads`, `--workers`, `--bind`) have no counterpart; the binary
  listens on `HOST` and `PORT`. The
  [Configuration Reference](Configuration-Reference) lists every setting.

### The data directory

The unit gives the service write access to `/var/lib/webssh` only, as the
account `webssh`.

- **The data is in `/var/lib/webssh`:** nothing to do. If the old service
  ran as another account, systemd changes the owner of the directory to
  `webssh` at the first start; for a way back, change it back first
  (`chown -R <old account>: /var/lib/webssh`).
- **The data is elsewhere:** either copy it, with both services stopped,
  `cp -a <old DATA_DIR>/. /var/lib/webssh/` and keep the original for the
  way back, or keep the path with a drop-in as under
  [Adjusting the sandbox](Install-in-LXC-Incus-Proxmox#adjusting-the-sandbox)
  (`ReadWritePaths=` and `Environment=DATA_DIR=`). The directory must belong
  to `webssh`, and every directory above it must be traversable for that
  account. A path below `/home` or `/root` cannot be kept; copy it.

If a first start without the right `SECRET_KEY` already created
`DATA_DIR/secret_key`, remove that file while the service is stopped after
setting `SECRET_KEY`; it holds a key that does not belong to the data.

### First start

```bash
systemctl daemon-reload
systemctl enable --now webssh
/usr/local/bin/webssh healthcheck && echo ready
journalctl -u webssh -n 30
```

The log shows `migration completed` and the report path
`DATA_DIR/go/migration-report-<UTC>.json`; read its `warnings` and
`pending_user_actions`. Everyone signs in once; passwords, second factors,
hosts, keys, saved passwords and host key trust are kept.

### Reverse proxy

A proxy that forwarded to Gunicorn on `127.0.0.1:5000` needs no change. A
Gunicorn unix socket has no counterpart: forward to
`http://127.0.0.1:5000`, with the WebSocket upgrade. Add
`client_max_body_size 5g;` and `proxy_request_buffering off;` as in
[Reverse proxy](Install-in-LXC-Incus-Proxmox#reverse-proxy).

### Way back and removing the old installation

Keep the checkout, its virtual environment, the old unit and the old
environment file until you no longer need the way back. To go back, stop
and disable `webssh`, move `/etc/systemd/system/webssh.service.d` away if
the old unit had the same name, restore the old unit and environment file
and start it; restore the old owner of the data first if it changed. To
start the binary again afterwards:

```bash
systemctl stop webssh
systemd-run --pty --wait --collect --quiet -p User=webssh -p Group=webssh \
  -p UMask=0077 -p EnvironmentFile=/etc/webssh/webssh.env \
  /usr/local/bin/webssh migrate --replace
systemctl start webssh
```

Once the way back is not needed, remove the 3.x data with `webssh legacy
purge` (same prefix, see
[Removing the 3.3 data](Upgrading-from-3.3#removing-the-33-data)), then the
checkout, the virtual environment and the old unit.

## Frontend assets

WebSSH has no frontend build pipeline. Browser dependencies are pinned in
`package.json`, copied to `static/vendor/`, committed and served locally. To
refresh them intentionally:

```bash
npm install
npm run vendor
npm run vendor:check
```

Do not add runtime CDN dependencies; the CSP and the vendor integrity
checks assume local assets.

## Continue

- [Configuration Reference](Configuration-Reference)
- [Development and Testing](Development-and-Testing)
- [Production Deployment](Production-Deployment)
