<p align="center">
  <img src="assets/webssh-logo.svg" alt="WebSSH" width="128" height="128">
</p>

<p align="center">
  <strong>WebSSH 3 - your self-hosted SSH, files and automation workspace.</strong>
</p>

<p align="center">
  <a href="https://getwebssh.com/">Product site</a> ·
  <a href="https://getwebssh.com/demo.html">Watch the full tour</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="https://github.com/bifrost0x/webssh/wiki">Documentation</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="https://github.com/bifrost0x/webssh/pkgs/container/webssh">Container image</a> ·
  <a href="https://github.com/bifrost0x/webssh/discussions">Discussions</a>
</p>

<p align="center">
  <a href="https://github.com/bifrost0x/webssh/actions/workflows/tests.yml"><img src="https://github.com/bifrost0x/webssh/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="https://github.com/bifrost0x/webssh/actions/workflows/github-code-scanning/codeql"><img src="https://github.com/bifrost0x/webssh/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a>
  <a href="https://github.com/bifrost0x/webssh/pkgs/container/webssh"><img src="https://img.shields.io/badge/container-GHCR-2496ED?logo=docker&logoColor=white" alt="GitHub Container Registry"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/bifrost0x/webssh?logo=go&logoColor=white" alt="Go version from go.mod"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2ea44f" alt="Apache 2.0 License"></a>
  <a href="https://getwebssh.com/code-graph/"><img src="https://img.shields.io/badge/Interactive%20Code--Map-open-6f42c1" alt="Interactive code map"></a>
  <a href="https://github.com/bifrost0x/webssh/releases"><img src="https://img.shields.io/github/v/release/bifrost0x/webssh?display_name=tag&sort=semver" alt="Latest release"></a>
  <a href="https://github.com/bifrost0x/webssh/stargazers"><img src="https://img.shields.io/github/stars/bifrost0x/webssh?style=flat&logo=github" alt="GitHub stars"></a>
  <a href="https://ca.unraid.net/apps/webssh-127za9h0wpj15t"><img src="https://img.shields.io/badge/Unraid-Community%20Apps-F15A2A?logo=unraid&logoColor=white" alt="WebSSH on Unraid Community Apps"></a>
  <img src="https://img.shields.io/badge/telemetry-none-2ea44f" alt="No telemetry">
</p>

## Product tour

<p align="center">
  <a href="https://getwebssh.com/demo.html">
    <img src="assets/dashboard.png" alt="WebSSH 3 dashboard with saved SSH routes and infrastructure" width="1100">
  </a>
</p>

WebSSH keeps terminal work, files, commands, diagnostics, and notes in one
responsive browser workspace. It is self-hosted and multi-user, and needs no
hosted control plane or CDN at runtime.

<details>
  <summary>Preview the animated product tour</summary>

  <p align="center">
    <img src="assets/webssh-demo.gif" alt="WebSSH tour showing a focused terminal, split sessions, the SFTP workspace, and account security" width="1100">
  </p>
</details>

## Why WebSSH

- **One workspace, not a terminal tab.** Keep SSH sessions, SFTP sources,
  commands, live Linux context, and notes aligned with the active server.
- **Self-hosted by design.** Accounts, profiles, encrypted keys, host trust,
  audit records, and application data remain on your WebSSH instance.
- **Clear boundaries.** Authentication, ownership checks, network policy,
  host-key verification and quotas are enforced on the server.
- **Useful from phone to workstation.** The same interface adapts from a focused
  mobile shell to multi-pane desktop operations.

## Features

The [WebSSH Wiki](https://github.com/bifrost0x/webssh/wiki) covers each area in
depth. Upgrading from 2.x? Read the
[WebSSH 3 changes and upgrade notes](docs/webssh-3.md).

### Overview and automation

- Status overview with host readiness, open sessions, automation results,
  reachability and recent activity, in a layout you arrange per account.
- **Needs attention** lists unverified host keys, missing jump hosts or SOCKS5
  proxies, changed saved passwords and failed runs.
- **Find hosts** scans a network range you name for SSH and SFTP servers, only
  on request, and opens the host form prefilled.
- Automation runs commands, command sets and templates now or on a cron
  schedule, for saved hosts or complete groups. Administrators enable it; it is
  disabled by default and requires HTTPS.
- Optional encrypted, per-account saved passwords, enabled by an administrator.

See the [automation guide](docs/automation.md) and
[credential guide](docs/credentials.md).

<details>
  <summary>See all eleven themes in WebSSH 3</summary>

  <img src="assets/webssh-themes.gif" alt="WebSSH 3 dashboard cycling through eleven themes" width="1100">
</details>

### Terminal workspace

- Multiple SSH sessions with tabs and 1-, 2-, or 4-pane layouts.
- Saved connections, jump hosts, key, password, SSH server PAM MFA, and
  optional Tailscale SSH authentication paths.
- Per-host [SOCKS5 proxy routes](docs/wiki/Profiles-Jump-Hosts-and-Commands.md#socks5-proxies)
  for terminal sessions and their SFTP files, with optional proxy login and remote DNS.
- Optional persistent remote shells through tmux.
- Optional [Herdr integration](docs/herdr.md), off by default: a read-only
  overview of the agents Herdr reports on connected hosts and Herdr as a terminal
  session mode.
- Broadcast input, terminal search, transcripts, reconnect controls, and
  configurable scrollback.
- Session-aware Files, Commands, Diagnostics, and Notes contexts.
- Named, account-owned workspace presets for pane layouts and saved hosts,
  with explicit connections and visible session-continuity guidance.
- **Active Session Monitoring** for supported Linux resource and runtime data.
- **Expanded Diagnostics** for resource history, processes, systemd services,
  and Docker containers.
- **Clipboard-Only Service Actions** that prepare allowlisted commands without
  executing the service change inside WebSSH.
- Per-account terminal appearance with four locally served Nerd Font Mono
  families; see the [terminal font guide](static/vendor/terminal-fonts/README.md).

### Files and transfers

- SFTP file workspace with independent tabs and one or two file panes; SMB
  sources are opt-in.
- Uploads, downloads, previews, inline text editing, and common file operations.
- Server-to-server transfers across SFTP and SMB sources with progress,
  cancellation, explicit conflict handling, and a shared transfer queue.
- Per-user ownership checks, size limits, quotas, and path validation.

SMB is disabled by default (`SMB_ENABLED=false`) and needs an exact
`SMB_ALLOWED_TARGETS` allowlist. WebSSH requires SMB 3.1.1 with signing and
encryption, never silently overwrites a destination and refuses symlink and
wide-link traversal. See the
[file workspace guide](https://github.com/bifrost0x/webssh/wiki/SFTP-File-Workspace-and-Transfers)
for authentication, access checks, limits and the trust boundary.

### Identity and security

- Local multi-user accounts with isolated profiles, keys, files, settings, and
  SSH host trust.
- Optional Passkeys, authenticator apps (TOTP), and one-time Recovery Codes.
- Optional OIDC, admin-configured GitHub App, and LDAP/Active Directory
  sign-in.
- Action-bound confirmation for protected account and administrative changes.
- Encrypted SSH private-key storage and per-user known-host decisions.
- CSRF protection, secure response headers, rate limits, request limits, audit
  logging, and production fail-closed checks.

### Operations and administration

- Docker and Docker Compose deployment with a persistent data volume.
- Health and readiness endpoints for deployment checks.
- User administration, registration controls, and structured audit export and
  retention.
- Online backup and restore with maintenance mode and explicit confirmation.
- Vendored browser dependencies, a same-origin Content Security Policy, and no
  built-in telemetry.

## Screenshots

Captured from the current interface with synthetic hosts and example data.

### Arrange the overview

<p align="center">
  <img src="assets/dashboard-customize.png" alt="WebSSH overview in layout editing mode with move, width and hide controls on every panel" width="1100">
</p>

Every panel can be moved, resized or hidden. The arrangement belongs to your
account and stacks in the same order on small screens.

### Find SSH hosts

<p align="center">
  <img src="assets/host-discovery.png" alt="WebSSH host discovery dialog listing SSH servers found in a network range, with saved hosts marked and Add buttons for new ones" width="1100">
</p>

Discovery reads only the greeting an SSH server sends by itself, marks hosts
you already saved and turns a result into a prefilled new host.

### Focused session workspace

<p align="center">
  <img src="assets/workspace-overview.png" alt="Connected WebSSH terminal with active-session controls and a notes workspace" width="1100">
</p>

The active session stays in the middle; files, commands and notes sit beside it.

### Multiple live sessions

<p align="center">
  <img src="assets/multi-session.png" alt="WebSSH desktop workspace with two live terminal panes and four session tabs" width="1100">
</p>

Split panes show several sessions side by side; each keeps its own state.

### Commands, favorites, and reusable sequences

<p align="center">
  <img src="assets/commandlibrary.png" alt="WebSSH Command Library with searchable command cards, operating-system filters, and separate Favorites and Command Sets tabs" width="1100">
</p>

Browse the library, keep frequently used entries in Favorites, and build
reusable Command Sets. Each has its own label, icon, and color.

<p align="center">
  <img src="assets/command-set-builder.png" alt="WebSSH Command Set editor with a searchable library, ordered steps, and per-step parameter controls" width="1100">
</p>

Arrange steps, review parameters, and assign a saved sequence to a connection.

### File workspace

<p align="center">
  <img src="assets/sftp-workspace.png" alt="WebSSH dual-pane file workspace with trusted sources and a transfer queue" width="1100">
</p>

Each pane has an explicit source, endpoint, path, trust state, and selection.

Optional SFTP Unix permissions (disabled by default) preview changes before
applying them; see the [permissions guide](https://github.com/bifrost0x/webssh/wiki/SFTP-File-Workspace-and-Transfers#unix-permissions).

### Review file changes before saving

<p align="center">
  <img src="assets/file-edit-review.png" alt="WebSSH file editor showing the destination, a colored line diff, original-file backup, and explicit save confirmation" width="1100">
</p>

Check the target and changed lines, optionally download the original, then
explicitly save the reviewed content.

<details>
  <summary>Preview the file editing workflow</summary>

<p align="center">
  <img src="assets/file-editing.gif" alt="WebSSH file workflow from dual-pane browsing through preview, editing, save confirmation, and transfer completion" width="1100">
</p>

</details>

### Security Center

<p align="center">
  <img src="assets/security-center.png" alt="WebSSH Security Center showing sign-in assurance, SSH host trust, Passkeys, TOTP, and Recovery Codes" width="1100">
</p>

The Security Center explains how the current sign-in confirms protected
changes and keeps factors and SSH trust in one account-owned view.

### Mobile workspace

<p align="center">
  <img src="assets/mobile-workspace.png" alt="WebSSH mobile terminal workspace with responsive session controls and connection status" width="360">
</p>

## Quick Start

Requires Docker with the Compose plugin on `linux/amd64` or `linux/arm64`.
Without Docker, for example in an unprivileged LXC, Incus or Proxmox
container, run the release binary as a systemd service instead:
[Install in LXC, Incus or Proxmox](https://github.com/bifrost0x/webssh/wiki/Install-in-LXC-Incus-Proxmox).

```bash
mkdir webssh-deployment
cd webssh-deployment
curl -O https://raw.githubusercontent.com/bifrost0x/webssh/main/docker-compose.yml
docker compose up -d
```

Open <http://localhost:5000>. On a new instance, create the first administrator
immediately from a trusted network. The one-time browser bootstrap closes after
that account exists. Readiness: `curl -fsS http://localhost:5000/ready`.

The supplied Compose file is intended for evaluation and trusted homelab
networks. It stores the database, generated application secret, user data, and
encrypted keys in the `webssh_data` volume, and it follows `latest`. For
controlled upgrades, pin a published version or verified image digest, keep
Compose files from the same release, and back up the data with matching
secrets. See
[upgrade and rollback guidance](https://github.com/bifrost0x/webssh/wiki/Upgrading-Rollback-and-FAQ).
Images published since 3.4.2 carry a GitHub build provenance attestation; check
one with the GitHub CLI before you deploy it:

```bash
gh attestation verify oci://ghcr.io/bifrost0x/webssh:<tag> -R bifrost0x/webssh
```

Do not expose this homelab configuration to the Internet unchanged. Read the
[Quick Start](https://github.com/bifrost0x/webssh/wiki/Quick-Start), the
[Production Deployment](https://github.com/bifrost0x/webssh/wiki/Production-Deployment)
guide and its [optional container restrictions](https://github.com/bifrost0x/webssh/wiki/Production-Deployment#optional-container-restrictions).

Since 3.4 the server is a single Go program. Compared with 3.3 the image is
about five times smaller and has no operating system packages or shell, the
server is ready in under a second, and it needs about half the memory. The
first start of 3.4 migrates existing 3.3 data once; read
[Upgrading to 3.4](https://github.com/bifrost0x/webssh/wiki/Upgrading-to-3.4)
before you upgrade.

## Security Boundary

<p align="center">
  <img src="docs/media/diagrams/system-trust-boundaries.png" alt="WebSSH trust boundaries from the browser through the single application process to owned SSH and SFTP targets" width="1100">
</p>

WebSSH is trusted infrastructure: it handles credentials, terminal I/O and file
data, and is not an end-to-end encrypted relay.

Keep these deployment contracts intact:

- Terminate HTTPS at a trusted boundary and protect the WebSSH host, data
  volume, logs, backups, and administrator accounts.
- Review SSH host-key fingerprints before trusting them and investigate
  unexpected changes.
- Exactly **one WebSSH process** serves a data directory. Live SSH state and
  the resource coordination are process-local; replicas are not supported.
- Realtime connection limits and SSH, transfer and job quotas form one
  capacity model; raise them together for more users.
- External OIDC or LDAP identity never bypasses the local account, ownership,
  or authorization model. Retain a tested local break-glass administrator.
- Native backups exclude saved remote passwords and SSH keys. They still contain
  account authentication data and may contain the persisted application secret;
  store them encrypted and off-host. After restore, reimport keys, recreate
  passwords, reassign credentials, and review and re-enable schedules.

See the [Security Model and Hardening](https://github.com/bifrost0x/webssh/wiki/Security-Model-and-Hardening)
guide and the project's [security policy](SECURITY.md) before exposing WebSSH
to untrusted networks.

## Documentation

Detailed guidance lives in the [WebSSH Wiki](https://github.com/bifrost0x/webssh/wiki);
its [versioned source](docs/wiki/Home.md) is reviewed with the code.

| Goal | Guide |
|---|---|
| Install with Docker | [Docker and Docker Compose](https://github.com/bifrost0x/webssh/wiki/Docker-and-Docker-Compose) |
| Install on Unraid | [Install on Unraid](https://github.com/bifrost0x/webssh/wiki/Install-on-Unraid) |
| Install without Docker (LXC, Incus, Proxmox) | [Install in LXC, Incus or Proxmox](https://github.com/bifrost0x/webssh/wiki/Install-in-LXC-Incus-Proxmox) |
| Upgrade from 3.3 | [Upgrading to 3.4](https://github.com/bifrost0x/webssh/wiki/Upgrading-to-3.4) |
| Deploy behind HTTPS | [Production Deployment](https://github.com/bifrost0x/webssh/wiki/Production-Deployment) |
| Configure every setting | [Configuration Reference](https://github.com/bifrost0x/webssh/wiki/Configuration-Reference) |
| Connect and verify hosts | [SSH Connections and Host Keys](https://github.com/bifrost0x/webssh/wiki/SSH-Connections-and-Host-Keys) |
| Use terminal and tmux sessions | [Terminal and Persistent tmux Sessions](https://github.com/bifrost0x/webssh/wiki/Terminal-and-Persistent-tmux-Sessions) |
| Work with files and transfers | [SFTP File Workspace and Transfers](https://github.com/bifrost0x/webssh/wiki/SFTP-File-Workspace-and-Transfers) |
| Configure authentication | [Authentication Overview](https://github.com/bifrost0x/webssh/wiki/Authentication-Overview) |
| Run backup or restore | [Backup, Restore and Secret Rotation](https://github.com/bifrost0x/webssh/wiki/Backup-Restore-and-Secret-Rotation) |
| Troubleshoot health checks | [Health Checks and Troubleshooting](https://github.com/bifrost0x/webssh/wiki/Health-Checks-and-Troubleshooting) |
| Understand the runtime | [Architecture and Runtime Lifecycle](https://github.com/bifrost0x/webssh/wiki/Architecture-and-Runtime-Lifecycle) |
| Develop and test locally | [Development and Testing](https://github.com/bifrost0x/webssh/wiki/Development-and-Testing) |

More: [roadmap](ROADMAP.md) · [project history](docs/project-history.md) ·
[planning and releases](docs/project-planning.md) · [product site](https://getwebssh.com/) ·
[code graph](https://getwebssh.com/code-graph/) · [container image](https://github.com/bifrost0x/webssh/pkgs/container/webssh)

## Contributing and Support

Bug reports and focused pull requests are welcome. For feature proposals and
architecture ideas, start with [GitHub Discussions](https://github.com/bifrost0x/webssh/discussions)
so the security and runtime boundaries can be reviewed before implementation.

- Read [Development and Testing](https://github.com/bifrost0x/webssh/wiki/Development-and-Testing).
- Use [Issues](https://github.com/bifrost0x/webssh/issues) for reproducible bugs.
- Report vulnerabilities privately through
  [GitHub Security Advisories](https://github.com/bifrost0x/webssh/security/advisories/new).
- Support ongoing work through [GitHub Sponsors](https://github.com/sponsors/bifrost0x),
  [Patreon](https://www.patreon.com/bifrost0x) or
  [Buy Me a Coffee](https://buymeacoffee.com/bifrost0x).

## Star History

<p align="center">
  <a href="https://www.star-history.com/#bifrost0x/webssh&Date">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=bifrost0x/webssh&type=Date&theme=dark">
      <img alt="Star history of bifrost0x/webssh" src="https://api.star-history.com/svg?repos=bifrost0x/webssh&type=Date" width="720">
    </picture>
  </a>
</p>

## License

WebSSH is available under the [Apache License 2.0](LICENSE).

Bundled third-party components retain their own licenses. See
[Licensing](docs/licensing.md) and [retained notices](THIRD-PARTY-NOTICES).
