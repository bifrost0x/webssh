# Container image, release binaries and systemd service

## Image

The `Dockerfile` at the repository root builds the image; `.dockerignore`
limits the build context to the Go module and the frontend assets. The 3.4
image replaces the 3.3 image; existing installations need no changes:

| | |
|---|---|
| Port | 5000 |
| Volumes | `/app/data`, `/app/recovery`; LDAP secrets under `/run/webssh-auth` |
| User | 1000:1000; Unraid runs it as 99:100 (`unraid/webssh.xml`) |
| Health check | `/app/webssh healthcheck` (exec form, 30 s / 5 s / 10 s / 3 retries) |
| 3.3 command forms | `/app/entrypoint.sh flask --app start:app <command>` (deprecated, prints a notice), `python /app/deployment/ldap_secret_cli.py <command>` and the `python`/`CMD-SHELL` health checks of the 3.3 Compose files still work through links to the binary; anything else is refused |

The image is `scratch` with the binary, the CA bundle, the license files and
the empty data directories; there is no shell. Two targets:

| Target | Tags | Content |
|---|---|---|
| `release` (default) | `<version>`, `<major>.<minor>` from release tags; `latest` and `main` from the default branch, so `latest` also moves with changes merged after a release | as above |
| `debug` | `<version>-debug`, `<major>.<minor>-debug`; `debug` from the default branch | the same image plus a static BusyBox, for inspecting volumes and the file system |

```sh
docker build --build-arg VERSION=<version> --build-arg VCS_REF="$(git rev-parse HEAD)" \
  -t webssh:local .
docker build --target debug \
  --build-arg VERSION=<version> --build-arg VCS_REF="$(git rev-parse HEAD)" -t webssh:local-debug .
```

`tests/image/check.sh` builds both targets and checks them, including the
unchanged Compose files of the 3.3 release and the Unraid user;
`TRIVY=1` adds the Trivy scan.

## Rebuild rhythm

The image contains three parts that age without a code change: the Go
standard library in the binary, the CA bundle in
`/etc/ssl/certs/ca-certificates.crt` (from Alpine's `ca-certificates-bundle`,
refreshed on every CI build through `OS_PACKAGE_REFRESH`) and the fallback
roots of `golang.org/x/crypto/x509roots/fallback`, which only apply when the
bundle is missing.

- **Every release** is built with the newest Go patch release, a freshly
  pulled CA bundle and the newest `x509roots/fallback` pseudo-version.
  Dependabot proposes the base images of the `Dockerfile`
  (`golang`, `alpine`, `busybox`) and the tagged Go modules weekly
  (`.github/dependabot.yml`). `x509roots/fallback` has no tagged
  releases, and Dependabot is not relied on to move a pseudo-version, so
  the release commit updates the fallback roots by hand:

  ```sh
  go get golang.org/x/crypto/x509roots/fallback@latest && go mod tidy
  ```
- **Go security release or a govulncheck/Trivy finding** in a shipped
  component: a patch release within 7 days, for critical findings as soon
  as possible.
- **CA bundle**: at the latest every 3 months a patch release, even without
  other changes, and earlier when Mozilla distrusts a root that the bundle
  still carries.
- The weekly security workflow (`.github/workflows/security.yml`) builds the
  image from `main` and scans it with Trivy; a finding starts the patch
  release above.

Republishing an existing version tag with a different digest is not done;
every rebuild is a new patch version.

## Release binaries

Linux only (amd64, arm64); Windows and macOS have no release binaries.

```sh
scripts/build-release-binaries.sh <version>
```

builds from a clean checkout into `dist/`: one reproducible
`webssh-<version>-linux-<arch>.tar.gz` per architecture with the binary,
`LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES` and the files of `deploy/systemd`
below `systemd/`, and `SHA256SUMS`. The binary
reports `<version> (<commit>)` with `webssh version`.

From 3.5.0 on, a tag `v<version>` attaches the archives to the release
(`.github/workflows/docker-publish.yml`), after the image was promoted:
`release-binaries-build` builds them twice with a read-only token and
compares the bytes; `release-binaries`, which compiles nothing, checks
them against `SHA256SUMS`, attests their build provenance
(`gh attestation verify <archive> -R bifrost0x/webssh --signer-workflow
bifrost0x/webssh/.github/workflows/docker-publish.yml --source-ref
refs/tags/v<version>`) and runs `scripts/publish-release-binaries.sh`. Releases of this repository are
immutable once published, so the job creates the release as a draft with
`docs/releases/v<version>.md` when none exists; publish the draft after the
job has attached the archives, not before. A release that is already
published without them fails the job.

## systemd service

`deploy/systemd/webssh.service` and `deploy/systemd/webssh.env.example` run
the release binary as a native service with the account `webssh`,
`DATA_DIR=/var/lib/webssh` and `BACKUP_TEMP_DIR=/var/lib/webssh-recovery`,
in a sandbox without capabilities.
`deploy/systemd/webssh.service.d/zzzz-webssh-sandbox.conf` is optional: it
restores the four sandbox options of the unit that the drop-in of
`images:` containers (Incus, LXC) switches off for every service; Proxmox
VE templates do not need it. In an unprivileged container the unit requires
nesting.
Installation, update, the way back and the drop-ins for cases that need
more:
[Install in LXC, Incus or Proxmox](../docs/wiki/Install-in-LXC-Incus-Proxmox.md).
`tests/native/check.sh` (CI job `native-service`) installs the release build
that way in a container with systemd, checks sign-in, SSH, SFTP, restart,
crash and stop, requires an exposure level of at most 1.5 from
`systemd-analyze security`, checks in the process that `/proc`, `/proc/sys`
and the cgroup tree are restricted, and repeats that with a copy of the
LXC drop-in and the sandbox drop-in.
