<p align="center">
  <img src="assets/webssh-logo.svg" alt="WebSSH" width="128" height="128">
</p>

<p align="center">
  <strong>WebSSH - your self-hosted SSH, files and automation workspace.</strong><br>
  For homelabs and small teams. Runs as one container or one service on your own hardware.
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="https://github.com/bifrost0x/webssh/wiki">Documentation</a> ·
  <a href="https://getwebssh.com/">Product site</a> ·
  <a href="https://getwebssh.com/demo.html">Watch the tour</a> ·
  <a href="https://github.com/bifrost0x/webssh/discussions">Discussions</a>
</p>

<p align="center">
  <a href="https://github.com/bifrost0x/webssh/releases"><img src="https://img.shields.io/github/v/release/bifrost0x/webssh?display_name=tag&sort=semver" alt="Latest release"></a>
  <a href="https://github.com/bifrost0x/webssh/actions/workflows/tests.yml"><img src="https://github.com/bifrost0x/webssh/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2ea44f" alt="Apache 2.0 License"></a>
  <a href="https://github.com/bifrost0x/webssh/pkgs/container/webssh"><img src="https://img.shields.io/badge/container-GHCR-2496ED?logo=docker&logoColor=white" alt="GitHub Container Registry"></a>
  <a href="https://ca.unraid.net/apps/webssh-127za9h0wpj15t"><img src="https://img.shields.io/badge/Unraid-Community%20Apps-F15A2A?logo=unraid&logoColor=white" alt="WebSSH on Unraid Community Apps"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/bifrost0x/webssh?logo=go&logoColor=white" alt="Go version from go.mod"></a>
  <img src="https://img.shields.io/badge/telemetry-none-2ea44f" alt="No telemetry">
</p>

<p align="center">
  <a href="https://getwebssh.com/demo.html"><img src="assets/dashboard.png" alt="WebSSH overview with host readiness, a city map of the servers and items that need attention" width="1100"></a>
</p>

<p align="center"><a href="https://www.youtube.com/watch?v=MB4xTWgvuNY"><img src="site/assets/webssh-juno-poster.jpg" alt="Video: all your servers in one browser tab" width="1100"><br>Watch the three-minute video on YouTube</a> (the host is computer-generated)</p>

WebSSH keeps SSH terminals, SFTP, SMB and local server files, commands,
diagnostics and notes in one browser workspace, and runs commands on many hosts now or on a
schedule. Accounts, keys and settings stay on your instance; there is no hosted
control plane, no CDN at runtime and no telemetry.

## Quick Start

**Docker Compose** (Linux, `amd64` or `arm64`):

```bash
mkdir webssh && cd webssh
curl -O https://raw.githubusercontent.com/bifrost0x/webssh/main/docker-compose.yml
docker compose up -d
```

**Unraid:** search for **WebSSH** in Community Applications and select
**Install** ([guide](https://github.com/bifrost0x/webssh/wiki/Install-on-Unraid)).

**LXC, Incus or Proxmox without Docker:** run the release binary with the
supplied systemd unit
([guide](https://github.com/bifrost0x/webssh/wiki/Install-in-LXC-Incus-Proxmox)).

Then open `http://<ip-address>:5000` and create the first account; it becomes
the administrator.

- **First start:** use the IP address or `localhost`. A DNS name works for this
  step only when it is listed in `ALLOWED_HOSTS`.
- **HTTPS:** this setup serves plain HTTP for a trusted network. Saved passwords
  and automation need HTTPS; set it up with
  [Production Deployment](https://github.com/bifrost0x/webssh/wiki/Production-Deployment)
  before WebSSH is reachable from other networks.
- **Next steps:** the [Quick Start guide](https://github.com/bifrost0x/webssh/wiki/Quick-Start)
  covers the defaults. Coming from 3.3, read
  [Upgrading from 3.3](https://github.com/bifrost0x/webssh/wiki/Upgrading-from-3.3) first.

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
depth.

### Overview and automation

- Status overview with host readiness, open sessions, automation results,
  reachability and recent activity, in a layout you arrange per account.
- [City map](https://github.com/bifrost0x/webssh/wiki/Profiles-Jump-Hosts-and-Commands#city-map)
  of your servers, and [one-click access](https://github.com/bifrost0x/webssh/wiki/Profiles-Jump-Hosts-and-Commands#machines-of-a-proxmox-host)
  to the LXC containers of a Proxmox VE host, without SSH in the container.
- **Find hosts** scans a network range you name for SSH and SFTP servers, only
  on request, and opens the host form prefilled. On a new installation only
  administrators can scan until they open it to all users.
- [Automation](https://github.com/bifrost0x/webssh/wiki/Automation) runs
  commands, command sets and templates now or on a cron schedule, for saved
  hosts or complete groups. Administrators enable it; it needs HTTPS.
- Optional, enabled by an administrator: encrypted
  [saved passwords](https://github.com/bifrost0x/webssh/wiki/Saved-Passwords), which need
  HTTPS, and [hosts shared](https://github.com/bifrost0x/webssh/wiki/Shared-Hosts) between accounts.
- Thirteen themes, and
  [copies of them with your own colours](https://github.com/bifrost0x/webssh/wiki/Overview-and-Dashboard#themes)
  for the interface and the terminal.

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/dashboard.png">
  <img src="assets/webssh-themes.webp" alt="WebSSH dashboard in thirteen themes, each with its own moving scene" width="1100">
</picture>

### Terminal workspace

- Multiple SSH sessions with tabs, 1-, 2-, or 4-pane layouts, or floating windows.
- Saved connections, jump hosts, per-host SOCKS5 proxy routes, key, password,
  SSH server PAM MFA and optional Tailscale SSH.
- Optional persistent remote shells through tmux, and an optional
  [Herdr integration](https://github.com/bifrost0x/webssh/wiki/Herdr-Integration).
- Broadcast input, terminal search, transcripts and reconnect controls.
- Session-aware Files, Commands, Diagnostics, and Notes contexts.
- **Active Session Monitoring** for supported Linux resource and runtime data.
- **Expanded Diagnostics** for resource history, processes, systemd services,
  Docker containers, and an [X-ray view](https://github.com/bifrost0x/webssh/wiki/X-ray-View) from domain to data.
- **Clipboard-Only Service Actions** that prepare allowlisted commands without
  executing the service change inside WebSSH.

### Files and transfers

- SFTP file workspace with independent tabs and one or two file panes;
  uploads, downloads, previews and inline editing with a reviewed diff.
- [Local directories](https://github.com/bifrost0x/webssh/wiki/Local-Directories)
  of the WebSSH server, shared by an administrator, as further file sources.
- Server-to-server transfers across SFTP, SMB and local sources with progress,
  cancellation, explicit conflict handling and a shared transfer queue.
- SMB is off by default (`SMB_ENABLED=false`) and needs an exact `SMB_ALLOWED_TARGETS`
  allowlist, SMB 3.1.1, signing and encryption; the overview lists the saved shares.

### Identity and operations

- Local multi-user accounts; optional Passkeys, authenticator apps, recovery
  codes, OIDC, GitHub App and LDAP/Active Directory sign-in.
- Action-bound confirmation for protected account and administrative changes.
- Encrypted SSH private keys and per-user host-key trust.
- Hybrid post-quantum key exchange (`mlkem768x25519-sha256`) with SSH
  servers that support it (OpenSSH 9.9 or later), shown in the session's status bar.
- Audit log, online backup and restore, health and readiness endpoints.
- Interface in English, German, French, Spanish, Vietnamese and Simplified
  Chinese.

## Screenshots

Captured from the current interface with synthetic hosts and example data. More
on the [product site](https://getwebssh.com/features.html).

<p align="center">
  <img src="assets/sftp-workspace.png" alt="WebSSH dual-pane file workspace with trusted sources and a transfer queue" width="1100">
</p>

<p align="center">
  <img src="assets/workspace-overview.png" alt="WebSSH session workspace with a connected terminal, files, commands and notes beside it" width="1100">
</p>

<p align="center">
  <img src="assets/automation.png" alt="WebSSH automation with a list of workflows and the steps, schedule, hosts and last results of the chosen one" width="1100">
</p>

<p align="center">
  <img src="assets/mobile-workspace.png" alt="WebSSH mobile terminal workspace with responsive session controls and connection status" width="360">
</p>

## How It Works

Four diagrams answer the questions people ask before they install WebSSH.
Each is drawn from the code and the Wiki; open one for full size.

<table>
  <tr>
    <td align="center" width="50%"><a href="docs/media/diagrams/ssh-keys.png"><img src="docs/media/diagrams/ssh-keys.png" alt="Diagram: where WebSSH stores SSH keys and what a stolen sign-in, a stolen backup or a taken-over server reaches" width="480"></a><br>Where do my SSH keys live?</td>
    <td align="center" width="50%"><a href="docs/media/diagrams/carry-on.png"><img src="docs/media/diagrams/carry-on.png" alt="Diagram: a terminal that keeps running when the laptop closes and continues on a phone, with and without tmux" width="480"></a><br>Close the laptop, carry on from your phone</td>
  </tr>
  <tr>
    <td align="center" width="50%"><a href="docs/media/diagrams/server-copy.png"><img src="docs/media/diagrams/server-copy.png" alt="Diagram: copying a file from one server to another through WebSSH, with replace, skip and cancel" width="480"></a><br>Copy from server A to server B without downloading</td>
    <td align="center" width="50%"><a href="docs/media/diagrams/night-runs.png"><img src="docs/media/diagrams/night-runs.png" alt="Diagram: a scheduled workflow on six hosts with a canary host first and the WebSSH host last" width="480"></a><br>One workflow, six hosts, 3 a.m.</td>
  </tr>
</table>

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
| Upgrade from 3.3 | [Upgrading from 3.3](https://github.com/bifrost0x/webssh/wiki/Upgrading-from-3.3) |
| Update, roll back, verify images | [Upgrading, Rollback and FAQ](https://github.com/bifrost0x/webssh/wiki/Upgrading-Rollback-and-FAQ) |
| Deploy behind HTTPS | [Production Deployment](https://github.com/bifrost0x/webssh/wiki/Production-Deployment) |
| Configure every setting | [Configuration Reference](https://github.com/bifrost0x/webssh/wiki/Configuration-Reference) |
| Connect and verify hosts | [SSH Connections and Host Keys](https://github.com/bifrost0x/webssh/wiki/SSH-Connections-and-Host-Keys) |
| Use terminal and tmux sessions | [Terminal and Persistent tmux Sessions](https://github.com/bifrost0x/webssh/wiki/Terminal-and-Persistent-tmux-Sessions) |
| Work with files and transfers | [SFTP and SMB File Workspace and Transfers](https://github.com/bifrost0x/webssh/wiki/SFTP-File-Workspace-and-Transfers) |
| Share server directories as file sources | [Local Directories](https://github.com/bifrost0x/webssh/wiki/Local-Directories) |
| Automate commands | [Automation](https://github.com/bifrost0x/webssh/wiki/Automation) |
| Save passwords for hosts | [Saved Passwords](https://github.com/bifrost0x/webssh/wiki/Saved-Passwords) |
| Configure authentication | [Authentication Overview](https://github.com/bifrost0x/webssh/wiki/Authentication-Overview) |
| Run backup or restore | [Backup, Restore and Secret Rotation](https://github.com/bifrost0x/webssh/wiki/Backup-Restore-and-Secret-Rotation) |
| Troubleshoot health checks | [Health Checks and Troubleshooting](https://github.com/bifrost0x/webssh/wiki/Health-Checks-and-Troubleshooting) |
| Understand the runtime | [Architecture and Runtime Lifecycle](https://github.com/bifrost0x/webssh/wiki/Architecture-and-Runtime-Lifecycle) |
| Develop and test locally | [Development and Testing](https://github.com/bifrost0x/webssh/wiki/Development-and-Testing) |

More: [releases](https://github.com/bifrost0x/webssh/releases) ·
[product site](https://getwebssh.com/) ·
[container image](https://github.com/bifrost0x/webssh/pkgs/container/webssh)

## Contributing and Support

Bug reports and focused pull requests are welcome. Propose features with the
[feature request template](https://github.com/bifrost0x/webssh/issues/new?template=feature_request.md);
architecture ideas can start in [GitHub Discussions](https://github.com/bifrost0x/webssh/discussions)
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

<p align="center">
  <a href="https://www.opensourcealternatives.to"><img src="https://www.opensourcealternatives.to/badge-osa.svg" alt="As seen on Open Source Alternatives"></a>
</p>
