# WebSSH 3

This document describes WebSSH 3. The release history remains the record of
shipped versions.

## Start where you work

Under **Settings > Preferences**, choose **Overview** or **Workspaces** as your
start page. The preference belongs to your account and survives sign-out.
Overview remains the default. Direct links, such as Automation, keep their target.
Choose the dashboard or the classic overview independently in the same settings.

The dashboard shows the state of your saved hosts, open sessions and
automation at a glance:

- Status tiles for host readiness, open sessions, automation success over the
  last 14 days and reachability.
- A route summary from WebSSH through direct routes and jump hosts to each host.
  **Open map** shows the complete topology; drag nodes there to arrange it.
  Arrangements are stored per account in this browser, separately for wide and
  narrow layouts, and are lost when browser storage is cleared.
- Host cards with platform, route and a readiness badge. Readiness comes from
  stored configuration only: unknown host keys, missing keys, changed saved
  passwords and missing jump hosts. Loading it never opens an SSH connection.
- A list of items that need attention, an automation chart with the next
  scheduled run, a platform breakdown with detected services, and recent
  activity. Selecting a service shows the hosts that run it.

### Platform and service detection

When a saved host connects, WebSSH reads a few fixed, read-only facts over a
separate SSH channel, at most once a week per host and only at connect time:
the platform and its family from `/etc/os-release` and similar markers (for
example Proxmox VE and Backup Server, TrueNAS, Unraid, Synology, QNAP, OpenWrt,
pfSense), the virtualization kind, and known services from active systemd
units, fixed install paths and snaps. If the SSH user may already use Docker
or Podman without sudo, it also lists the image names of running containers
and maps known ones (for example Nextcloud, Home Assistant, Jellyfin, Immich,
Paperless, Grafana). Nothing is installed or changed, no command is run with
elevated rights, and only values that map to a fixed catalog or strict pattern
are stored with the host in WebSSH. Windows, MikroTik and Cisco hosts are
recognised from the SSH greeting of the connection only and are never probed. See
[Platform and service detection](wiki/Profiles-Jump-Hosts-and-Commands.md#platform-and-service-detection)
for the complete list of what is and is not collected.

Whether a restart is required and how many package updates are pending is
never checked automatically. Run the **Updates and restart status** workflow
template, or approve a schedule for it; the overview then shows a required
restart and pending security updates under **Needs attention** and on the host
cards, with the time of the run. Facts older than a week are no longer shown.
See [Automation](automation.md#keep-restart-and-update-status-current).

Choosing a manual icon for a host turns the platform and service probes off for
it, which also suits keys restricted to a forced command. A role assigned to a
host does not.

Select **Customize** to arrange the dashboard: drag a panel by its handle,
resize it from its corner, change its width with the panel buttons, hide it or
show it again from the edit bar. The arrow keys move a focused panel handle.
**Reset layout** restores the default. The layout is stored per account; on
narrow screens panels stack in the same order and follow their content height.

Items under **Needs attention** can be dismissed one by one or all at once. A
dismissed item stays hidden for this account until the situation changes, for
example a new failed run or another host without a verified host key. **Show
again** brings dismissed items back.

Press <kbd>/</kbd> to search hosts, <kbd>Enter</kbd> to connect to the first
match and the arrow keys to move between hosts.

### Reachability checks

Under **Settings > Preferences > Host reachability on Overview** each account chooses how
the dashboard checks whether hosts answer:

| Mode | Behavior |
| --- | --- |
| When I ask (default) | Checks run only when you select **Check now**. |
| Automatically while Overview is open | Checks run when the dashboard opens and every five minutes while it is visible. |
| Never | No checks are made. |

A check opens a TCP connection to the SSH port, reads for at most one second
the identification line the server sends by itself, and closes it. It sends
nothing, starts no SSH handshake and uses no credentials. When that line names
a platform (for example Debian or Ubuntu), a directly reached host shows it as
an unverified hint until a connection detects the platform; a detection or a
manual icon choice always takes precedence. Hosts behind a jump host are
reported through the jump host, which is the only system WebSSH contacts
directly, so they get no hint from it. Checks follow the same network policy as SSH connections
(`BLOCK_INTERNAL_SSH`, `SSH_ALLOWED_INTERNAL_NETWORKS`); blocked destinations
are reported as blocked, not probed. A check covers at most 50 hosts, results
are reused for 60 seconds, and each account is rate limited. The last result
stays visible for up to 30 minutes after leaving or reloading the overview, as
long as the saved hosts are unchanged; showing it does not contact any host.

### Finding hosts

**Find hosts** in the Hosts view (or on the overview's Hosts panel) looks for
SSH and SFTP servers in a network range you enter, for example
`192.168.1.0/24`. It only runs when you start it. It is not offered in the
`production` profile, where the server could otherwise be used to scan third
parties.

- A scan covers at most 256 addresses and up to three ports (default 22).
- Each address and port gets one TCP connection. WebSSH reads the greeting an
  SSH server sends by itself and closes the connection. It never logs in and
  sends no data or credentials.
- New connection attempts are paced to about three per second, with at most
  three in flight, so a /24 takes roughly 90 seconds. The scan is not hidden:
  firewalls or intrusion detection may still record it. Only scan networks you
  are responsible for.
- The SSH network policy applies (`BLOCK_INTERNAL_SSH`,
  `SSH_ALLOWED_INTERNAL_NETWORKS`); addresses SSH may not reach are skipped and
  counted as not allowed.
- One scan per account runs at a time, at most two in the whole instance, and
  each account can start ten scans per hour (limits are per account, so users
  behind one address do not block each other). Logging out or locking an
  account stops its scans. Only SSH servers are reported. Scans can be stopped, end on
  shutdown, are recorded in the audit log and their results are kept in memory
  for 15 minutes.
- Results show the address, the reverse DNS name, the SSH software and an
  operating-system hint from the greeting, and mark endpoints that are already
  saved. **Add** opens the host form prefilled with name, address and port.

## Reusable operations

Automation combines editable templates, your command library and command sets.
Review target hosts before immediate execution, or create a timezone-aware
schedule. Run history includes bounded stdout/stderr, exit status and duration.
Unknown outcomes remain explicitly unknown, rather than reported as success.
Finished runs can be deleted from the history. Runs on several hosts can be
compared per step: hosts with the same status, exit code and output are grouped,
so differences stand out.
Automation is administrator-controlled and disabled by default. Direct SSH and
hosts behind one saved jump host are supported; gateway and Tailscale automation
routes are not supported.
See [Automation](automation.md) for prerequisites, sudo behavior, output limits,
schedule invalidation and cancellation boundaries.

## Credentials and upgrades

Optional saved passwords are encrypted per account and can be assigned to saved
hosts, jump hosts and supported file sources. A host uses one saved password;
replacement changes its assignment. Existing sessions are not reauthenticated.

Back up application data before upgrading and preserve the instance secret.
Application backup exports deliberately omit stored passwords, legacy vaults
and SSH private keys. These must be re-provisioned after restore from a separate
trusted source. Backup archives still contain sensitive account/configuration
data and may contain the instance secret; protect them. Internal administrative
rollback snapshots have different contents and are not portable user exports.
See [Credentials](credentials.md) and the [backup guide](wiki/Backup-Restore-and-Secret-Rotation.md).

## Media

The README and product tour use browser captures of version 3 with
prepared example data, never a user's servers or credentials. The theme GIF
shows all eleven themes. The silent video and slide gallery are visual tours;
they do not claim successful operations on real servers. The narrated tour on
the product site shows version 3 with the same kind of prepared example data.

## Release validation

[v3.0.0](https://github.com/bifrost0x/webssh/releases/tag/v3.0.0) was published on
2026-11-08, [v3.1.0](https://github.com/bifrost0x/webssh/releases/tag/v3.1.0) on
2026-11-14, [v3.2.0](https://github.com/bifrost0x/webssh/releases/tag/v3.2.0) on
2026-11-15, [v3.3.0](https://github.com/bifrost0x/webssh/releases/tag/v3.3.0) on
2026-11-23, [v3.3.1](https://github.com/bifrost0x/webssh/releases/tag/v3.3.1) on
2026-11-28 and [v3.4.0](https://github.com/bifrost0x/webssh/releases/tag/v3.4.0),
[v3.4.1](https://github.com/bifrost0x/webssh/releases/tag/v3.4.1) and
[v3.4.2](https://github.com/bifrost0x/webssh/releases/tag/v3.4.2) on
2026-11-29, each after its tag revision passed these gates; the release notes
([3.0.0](releases/v3.0.0.md), [3.1.0](releases/v3.1.0.md),
[3.2.0](releases/v3.2.0.md), [3.3.0](releases/v3.3.0.md),
[3.3.1](releases/v3.3.1.md), [3.4.0](releases/v3.4.0.md),
[3.4.1](releases/v3.4.1.md), [3.4.2](releases/v3.4.2.md)) record the image
identity or name the tag build as its source. The release workflow derives
container tags such as `3.4.0` and `3.4` from the Git tag `v3.4.0`. 3.3.1 is
the last release of the Python server; 3.4 replaces it with a server written
in Go.

Before publication:

- Run CI and native AMD64/ARM64 image acceptance against the final revision.
  Emulated ARM64 checks do not replace native acceptance.
- Rebuild and scan the final image. Since 3.4 it holds no OS packages, but
  the Go standard library, the Go modules and the CA bundle age without a
  code change. Imported backup databases are parsed during verification,
  including upload verification; administrator authorization does not make an
  external archive trustworthy.
- Recheck backup, restore and rollback against that image. Exported credentials
  remain excluded; internal rollback snapshots must preserve recovery state.
- Assess every remaining scanner finding. A release with unresolved findings
  needs an explicit, documented maintainer decision.

Checksums establish archive integrity, not the provenance of an imported backup.
Use backups from controlled, trusted sources. Do not interpret successful
validation as proof that an arbitrary SQLite database is safe to parse.

## First-login tour

An optional eight-step tour introduces the overview, hosts, workspaces, files, commands and automation after login. Back and Next move between the actual application views without connecting to hosts or executing commands. Every account sees the version 3 tour once after login. Skipping closes it and is remembered for the account; completing it requires checking the acknowledgement on step eight. Reopen it at any time from the account menu with Product tour.

The final steps show an allowlisted view of effective deployment flags and administrator feature policies. Authentication features also require their readiness and administrator gates. No environment secrets, host paths or Compose contents are exposed. Process root status is not a statement about Docker privileges, host mounts or remote SSH/sudo permissions. Documentation links open the product Wiki; administration links are shown only to administrators when the admin panel is available.


## Realtime connections and origins

With `CORS_ORIGINS=*` (the homelab Compose default), version 3 accepts
realtime connections only from pages served from the address the browser used
for WebSSH, any IP or hostname, any port. Before, any page on the same site, for
example another service on a different port of the same host, could open a
connection with the user's session. Direct access is unaffected. A reverse
proxy must pass the original Host header including a non-default port
(`$http_host` in nginx) or set `X-Forwarded-Host` with `TRUSTED_PROXIES`. A
front end deliberately served from another origin can set
`SOCKETIO_ALLOW_ANY_ORIGIN=true`; the production profile refuses that setting.
Refused connections are logged as "Realtime connection from another origin
refused".

## Configuration ownership during upgrades

Version 3 manages file permission changes, server operations, tmux availability,
the tmux preselection and automation under **Administration → Integrations**.
Existing Compose and `.env` files keep working unchanged for all of 3.x.

Rules:

1. A non-empty environment value for one of these switches wins and locks the
   Admin switch. Settings names the variable, the effective value and the saved
   Admin value. An empty value (`X=` or `X=${X:-}`) counts as not set.
2. Until an administrator changes the switch, the stored value follows the
   last explicit environment value. Removing the line later keeps the behavior
   the operator set last and unlocks the switch; it never revives an older
   value.
3. `REGISTRATION_ENABLED` stays an initial value, as in 2.x: a choice saved in
   Administration wins. The production profile always disables registration.
4. Product defaults: tmux available but not preselected; file permissions,
   server operations, automation and saved passwords off. Saved passwords stay
   on when a 2.x vault exists.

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

An administrator's own choice is kept: a later environment value wins while
it is set, and the Admin choice applies again once the line is removed.
Without a value in the environment, an administrator can enable these
features in the web interface (with reauthentication); set the variable to
`false` to keep a feature off for good. Changing the effective automation
value between restarts revokes approved schedules.

Installations started without the example Compose (plain `docker run` or a
source install whose `.env` lacks `TMUX_ENABLED`) now offer tmux by default;
it stays unselected until a user enables it for a host or connection.
A rollback to 2.x ignores the stored Admin values and follows its environment.

Authentication capabilities retain separate readiness and activation checks.
TOTP capability is available by default; Admin activation remains required.

## Task-first access and recovery guidance

The dashboard offers active sessions, favorites and recent hosts before its detailed panels, falling back to saved hosts for new accounts. The first-connection checklist observes host configuration, authentication, host trust, terminal and Files progress without connecting automatically. Configuration readiness and TCP reachability remain separate; neither certifies remote login or permissions. Existing classic and customized dashboard layouts remain available.

The command library distinguishes a fixed system template from its known effect. Inspection browsing keeps advanced commands available through search or All tasks. Exact-template impact hints do not validate custom arguments or guarantee a safe remote result.

Workspace presets retain account-owned host references and pane choices without storing credentials or replaying commands. After a portable restore, an account-specific reminder opens Recovery check; marking the steps reviewed dismisses only that reminder and does not verify recovery or authorize any connection or schedule. See the terminal, credentials and backup guides for details.
