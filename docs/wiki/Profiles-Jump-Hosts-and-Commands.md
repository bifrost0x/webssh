# Profiles, Jump Hosts and Commands

Saved connection data is private to each WebSSH account. Profiles intentionally
exclude plaintext SSH, jump-host and SOCKS5 proxy passwords. Optional saved
passwords are encrypted separately and assigned to the corresponding host or route; see
[Saved Passwords](Saved-Passwords).

## Find hosts in a network

![Host discovery dialog listing SSH servers found in a network range, with saved hosts marked and Add buttons for new ones](https://github.com/bifrost0x/webssh/blob/main/assets/host-discovery.png?raw=true)

**Find hosts** in the Hosts view, or on the overview's Hosts panel, looks for
SSH and SFTP servers in a network range you enter (at most 256 addresses and
three ports). It runs only when you start it and is not offered in the
`production` profile. On a new installation only administrators can scan;
**Host discovery for all users** in Administration opens it to every account.
Installations upgraded from 3.3 keep it open to everyone.

- Each address and port gets one TCP connection. WebSSH reads the greeting an
  SSH server sends by itself and closes the connection; it never logs in and
  sends no credentials.
- Attempts are paced to about three per second with at most three in flight,
  so a /24 takes roughly 90 seconds. The scan is not hidden: firewalls or
  intrusion detection may record it. Scan only networks you are responsible for.
- The SSH network policy applies. Addresses that SSH may not reach are skipped.
- Results show the address, reverse DNS name, SSH software and a platform hint,
  and mark endpoints already saved. **Add** opens the new-host form prefilled
  with name, address and port; leaving it asks before discarding the values.
- One scan per account runs at a time; ten scans per account per hour. Logging
  out stops the account's scans.
- The security audit log records `HOST_DISCOVERY_STARTED` with `user_id`,
  `network`, `addresses` and `ports` (for example `[22, 2222]`), and
  `HOST_DISCOVERY_FINISHED` with `state`, `checked`, `found` and `blocked`.

## Saved profiles

A profile can store:

- display name;
- hostname, port, and remote username;
- selected stored key;
- selected jump host or SOCKS5 proxy;
- tmux preference;
- Tailscale authorization mode when allowed;
- post-connect startup behavior;
- flat group and sort position;
- favorite state;
- the mark **This host runs WebSSH**: automation runs such a host last and
  alone and warns before the start (see the
  [automation guide](Automation#the-host-that-runs-webssh)).

Profiles without a usable saved credential open the connection form at the required field.
Profiles that need no password, such as a usable stored key or authorized
Tailscale mode, can launch directly from an empty pane.

Use **Duplicate** in the Hosts manager to create a new draft from an existing
profile. The draft copies connection, authentication-reference, route,
group, and post-connect settings, adds a localized “copy” suffix to the
bounded name, and has no source profile ID. Saving therefore creates a separate
profile and never overwrites the original. Passwords remain excluded because
they are never stored in profiles.

## Platform and service detection

When a saved host in **Automatic** icon mode connects, WebSSH runs one
read-only probe over a separate SSH channel and stores what it recognized with
the profile. It runs at connect time only, at most once a week per host, and
never on a schedule of its own. Quick connections are not probed. The probe
needs `/bin/sh` on the host and runs under it from sh, bash, zsh, fish, csh or
tcsh as the login shell: it is sent as one single-quoted line without the
characters csh and tcsh would still expand there (a newline, or `!` as a
history reference). A BSD csh with the classic 1024-character word limit may
refuse it; then nothing runs and the host is shown as not determinable. nu has
not been tried.

The probe collects:

- the platform, from `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`), the
  kernel name and fixed markers such as Proxmox VE, Proxmox Backup Server,
  TrueNAS, OPNsense, pfSense, Unraid, Synology, QNAP, OpenWrt or UniFi;
- the distribution family and version, and the distribution ID when it is not
  in the catalog (for example Omarchy on Arch Linux, shown with the Arch Linux
  icon and marked as derived from its family);
- the virtualization kind (bare metal, VM, LXC, container or WSL), whether the
  system boots into a graphical target and, on Proxmox VE, the number of guests;
- known services from active systemd units, fixed install paths and snaps, at
  most 24 per host; on a host with more, VPN and overlay networks (WireGuard,
  Tailscale, ZeroTier, OpenVPN) and one service per host role (for example
  Home Assistant, Nextcloud, Immich, Jellyfin, Vaultwarden) are kept first,
  then the other applications, and container runtimes, web servers and
  databases are left out first;
- where the SSH user may already use Docker or Podman without sudo, the image
  names of running containers, mapped to known services, and whether that
  access worked. Both are asked only through an existing local daemon socket
  (`/var/run/docker.sock`, the rootless Docker or the Podman API socket);
  Docker contexts and `DOCKER_HOST` are never followed. On systemd hosts
  Docker is not asked while `docker.socket` is active and `docker.service` is
  not, because the query would start the stopped daemon; the same holds for
  a rootless socket with the user's own service manager, and when that
  manager cannot be reached. Docker is then listed without its access state.
  A daemon that holds its own socket (the snap, vendor units, a `dockerd`
  started by hand) and hosts without systemd are asked as usual. Podman is
  asked through its socket even if `podman.socket` starts the Podman API
  service for that; the service exits when idle and starts no containers. A
  Docker socket that links to the Podman socket, as podman-docker sets it
  up, counts as Podman.

Only values that map to a fixed catalog entry or a strict pattern are stored.
The probe never stores raw command output, host names, IP addresses, user
names, file contents, process lists or container names, installs nothing,
changes nothing and runs nothing with elevated rights. Proxmox VE hosts have
additions, described in [Machines of a Proxmox host](#machines-of-a-proxmox-host), and so have
their virtual machines and containers, see [City map](#city-map).

Windows, MikroTik RouterOS and Cisco IOS hosts are recognized only from their
SSH greeting. **Find hosts** and the reachability check read it without logging
in, so what they read only labels the host: it never removes stored facts and
never decides whether the probe runs.

On connect, WebSSH takes the greeting
from the logged-in connection, whose host key was verified. When it names one
of these systems, the probe does not run and what an earlier probe found at
that endpoint is dropped. When it names another platform, or none, a stored
Windows, MikroTik or Cisco hint is replaced and the probe keeps its usual
schedule. If the greeting differs from the one of the previous logged-in
connection, the probe runs on that connection, provided it last ran more than a
day ago. Alternating greetings therefore trigger it at most once a day. What the
overview read without logging in never counts as such a change. A Dropbear
greeting marks a host as embedded until a connection detects more.

When a host answers
with something other than the probe output, for example a forced command or a
menu, the profile records that detection is not possible, keeps any facts an
earlier run found and does not run the probe again for a week. A host that
prints nothing within four seconds, or only color or window title sequences,
may only have a slow login shell, so it is asked again after a day and an
earlier detection stays as it is. When the probe starts answering but
does not finish within four seconds, for example on a hung network mount,
stored facts stay as they are and it runs again after a day. The same applies
to any other failure once the probe was sent, such as a connection that closes
meanwhile.

If the connection store is full, the attempt is kept in memory
instead, so the probe still does not repeat on every login. That memory
belongs to the server process: it is lost when WebSSH restarts, and each
server process keeps its own.

The host icon shows where its platform came from: a manual choice, a detection,
the SSH greeting, the host name, a detection that found no known platform, or
"not detected yet". Choosing a manual icon turns detection off for that host. A
role assigned to the host (the **Role** field, or the `role_override` field of
a host import) does not.

## Machines of a Proxmox host

A saved host that detection recognized as Proxmox VE and that signs in as
`root` shows the machines of its node. Every connection to the host reads them
once over a separate SSH channel, and so does a reading of the
[X-ray view](X-ray-View#containers-and-machines), which shows them as blocks;
nothing runs on a schedule. The list comes from
`pvesh get /cluster/resources --type vm`, the network lines (`net0`, `ipconfig0`
and so on) from the machine configurations in `/etc/pve`. WebSSH stores the number
(VMID), kind, name, status, MAC addresses and fixed IP addresses of at most 200
machines with the saved host, together with the time.
When reading fails, the last list stays. Machines on other nodes of a cluster
are left out, because their containers can only be opened on their own node.

- The host card in the dashboard shows running LXC containers as buttons.
  **+N** opens the host details with every machine, including stopped
  containers and virtual machines, and the time of the list.
- The **City map** under **Infrastructure** on the dashboard shows every machine
  on the platform of its Proxmox host, see [City map](#city-map).
- The **Hosts** list of the workspaces shows the running containers below their
  host. The number beside the host folds them in and out; more than eight
  start folded in.
- The search of the dashboard also finds a host by the name of its machines.
  Enter opens the container when only its name matches.
- A click on a running container connects to the host as usual and starts
  `/usr/sbin/pct enter <VMID>` instead of the login shell. The container needs
  no SSH server, password or key of its own.

The tab is named after the container and the host and belongs to the container
only: **Files**, **Diagnostics** and the server tools stay off there, because they
would work on the host. The host list and the side panel close so that the
terminal gets the whole width; both open again by hand, and the side panel comes
back with the next tab of a host. In a split view or in windows it stays while a
host is open beside the container.

Startup commands, tmux and Herdr do not apply. Leaving
the container with `exit` ends the session, and a reconnect opens the same
container, never a shell on the host. A container that was stopped after the
list was read answers with the message of `pct`, and the session ends.

`pct enter` sets `TERM=linux` inside the container. Programs that expect
`xterm-256color` show fewer colors there.

Not offered: other users than `root`, hosts with a manually chosen icon,
starting or stopping machines, and consoles of virtual machines. A virtual
machine with an SSH server is added as its own saved host.

### City map

![City map with the machines of a Proxmox host on one platform, servers behind a jump host on another, and the route of the chosen container](https://github.com/bifrost0x/webssh/blob/main/assets/city-map.png?raw=true)

**Infrastructure** on the dashboard opens with the city map: it shows where each
server runs and how it is reached. **Classic** draws only the routes to the
saved hosts; the choice is kept in the browser.

- Each saved Proxmox host is a platform with its machines. Servers without a
  saved Proxmox host share a platform of their own, servers behind a
  jump host or SOCKS5 proxy on one behind it.
- A click on a server shows what it runs on and its route, with a button to
  connect. A machine that is not saved yet offers **Save as host** instead, or
  **Connect** when it is a running container.
- When the names of all servers no longer fit, the map shows areas. A click on
  an area opens it, a click on the empty ground or **Escape** leads back.
- With more than four jump hosts or proxies that have servers of their own, or
  with more areas than the panel has room for, the classic view is shown and a
  line below it says so.

A saved host and a machine of a Proxmox host are one server on the map when
they share a network card. When a card is not known on both sides, the fixed
IP address counts, then the name. Only addresses that no other sign contradicts
are used, because private addresses may repeat behind different jump hosts.

To know the card, WebSSH reads the MAC addresses of a saved host from
`/sys/class/net` when it connects, at most once a week. It does so only for hosts that
detection recognized as a virtual machine or container, and only while your
account has a saved Proxmox host with a machine list. A manually chosen icon
turns this off for the host.

## Private host context

Open **Host context** from a saved host's action menu, or from the active
session's **Notes** tools. Host notes are separate from the global notepad.
Each saved profile has its own private context, even when two profiles use the
same hostname. A session opened without its saved host, for example through
Quick Connect, uses the context of the saved host with the same destination,
user and route; with several, the most recently edited one. A connection
that matches no saved host has no context.

Context supports up to 100000 characters of notes, 20 favorite absolute remote
directory paths, and references to 20 command sets belonging to your account.
Use **Save** to persist changes. A concurrent change preserves your local draft
and reports a conflict; copy your changes before choosing **Discard draft and
reload**. Drafts also survive switching contexts within the open page; reloads
retain saved content only.

For a connected session explicitly launched from that saved profile, directory
buttons open its SFTP source and command-set buttons open the existing command
launcher. Command insertion and execution retain the launcher's normal preview
and confirmation behavior. Actions stop when the active session changes. Missing
or deleted command sets appear unavailable and can be removed from assignments.
Opening context never establishes or restores an SSH connection.

Context is stored in the database with a limit of 4 MiB and 2000 contexts
per account, and is part of every backup. Contexts of deleted profiles are
removed on the next context write.

## Host roles and where they are shown

Every host has a role: Hypervisor, Backup, Storage, Container host, Documents,
Photos, Media, Cloud, Smart home, Network, Monitoring, Development, Passwords,
Database, Web, Workstation or Server. WebSSH works it out in the browser from
the platform and services that the connect-time probe stored (see above); it
adds no request, no probe and no setting on the server. The first of these
steps that matches names the role:

1. The platform: Hypervisor for Proxmox VE, Backup for Proxmox Backup Server,
   Storage for TrueNAS, Unraid, Synology and QNAP, Smart home for Home
   Assistant, Network for OPNsense, pfSense, OpenWrt, MikroTik, Cisco and
   Ubiquiti, Container host for the Docker platform.
2. A container runtime or its tooling among the services (Docker, Podman,
   Portainer, k3s, Watchtower, Dozzle): Container host, whichever
   applications the host runs.
3. The services, in this order:
   1. Photos: Immich, PhotoPrism.
   2. Documents: Paperless.
   3. Cloud: Nextcloud, ownCloud, Seafile.
   4. Media: Jellyfin, Plex, Emby.
   5. Smart home: Home Assistant.
   6. Network: Pi-hole, AdGuard.
   7. Monitoring: Grafana, Prometheus, Uptime Kuma, Zabbix, Netdata.
   8. Development: Gitea, GitLab.
   9. Passwords: Vaultwarden.
   10. Database: MariaDB, PostgreSQL, Redis, MongoDB, InfluxDB.
   11. Web: nginx, Apache, Caddy, Traefik, Nginx Proxy Manager, HAProxy.

So a platform always beats the services: a router platform that also runs
Jellyfin is a Network host, and a TrueNAS or Proxmox host that runs Docker
keeps its Storage or Hypervisor role.

On any other host a container runtime
makes it a Container host, also when it runs Paperless or Immich in
containers; the same applications without a runtime still give Documents or
Photos. The same goes for a graphical host.

Database and Web describe hosts
that run nothing but infrastructure: Database allows only databases and web
servers, Web only web servers. One more application and the host does not
match them.

VPN and overlay networks (WireGuard, Tailscale, ZeroTier,
OpenVPN) say how a host is reached, not what it is: the rules ignore them,
and they come after all other services. A host that boots into a
graphical target and matched nothing is a Workstation, also when it runs a
VPN overlay; another host that runs nothing but VPN overlays is a Network
host; anything else is a Server. A role chosen by hand always wins.

Wherever services are named, the apps come first and what the host runs on
follows: databases and search stores, web servers and proxies, container
runtimes and their managers, VPNs and resolvers. A line of text names at most
three services and counts the rest ("Jellyfin, Bazarr, Overseerr +9"); the
same rule applies to the identity line, the window title bar and the classic
overview.

Only a chosen platform, a detected one or a distribution family derived from
detection (for example Debian-based) can name a role through the platform. A
greeting or host-name hint never does. In the host editor, the **Role** field
offers **Automatic** and the 17 roles. A manual role only changes how the host
is shown: detection keeps running and keeps its schedule.

Each role has its own accent color, tuned per theme; forced-colors mode uses
the system colors.

The overview shows, per host:

- a role pill, a card edge and tint in the role color, and the platform icon
  on a role-tinted tile;
- the system line with the virtualization kind (for example
  `Debian 12 · LXC`, or the distribution and its family for a derived one);
- the apps as chips with their name, and their logo where WebSSH bundles one
  (never a two-letter stand-in), the role's own app first; two lines at most,
  the rest behind `+n`, which names them and opens the details. Hosts without
  apps say "No apps detected", hosts not detected yet "Services are read on
  the next connection.";
- one quiet line "Runs on …" with what the host runs on;
- a guest count on hypervisors and a hint when running containers could not be
  read because the SSH user may not use the Docker socket;
- status and actions at the bottom of the card; the cards of a row have the
  same height, so they line up across the row;
- the details of the host, opened by a click on its logo or name: a popover
  (on a phone a sheet at the bottom) with the **Host profile** (system,
  machine, services, role and how it was reached: manual, derived from a
  platform or service, the graphical desktop, or default; the detection
  source with its date) and the **Configuration readiness** notes. The
  profile says when the facts are older than seven days; they are refreshed
  on the next connection. With a manual platform icon it says that detection
  is off instead, since such a host is not probed again.

**Arrange** in the heading of the Hosts panel lets you order the host cards
yourself. Every card gets a handle: drag it with the mouse or a finger, or
focus it and use the arrow keys to move the host earlier or later, Home and
End to move it to the first or last place. A screen reader announces the new
position. The order is flat across groups and saved to your account on the
server, so it follows you to other browsers. Favorites always come first;
your order applies among the favorites and among the other hosts. New hosts
appear at the end, and **Reset order** returns to the default order
(favorites, then group, position in the group and name). While a search or
filter is active, the order is kept but cannot be changed. The host list,
the rail and the classic overview keep their own order by group.

Search in the overview also matches role, platform and service names. The
classic overview layout keeps its compact rows: platform icon, virtualization
badge, role pill and the names of the services, without tint or profile.

In the workspace, tabs carry the role color as an edge and no service logos,
so the host name has the whole tab. Above each terminal in the grid, an
identity line names the role, the host, the system and the services as text;
when space is short, the service names are shortened before the host name. In window mode the
same information sits in the window's title bar. A saved host that is a plain
Server with no known system, machine or service gets no identity line, and
its terminal keeps the full pane. Rows in the host rail on the left have a
role edge and no service logos, and a **Group / Role** switch groups the rail
by role instead of by group. The choice is stored in the browser (`localStorage`), not on the server, and the switch
does not exist in the classic layout. The **Hosts** switch shows the rail at
every window width from 768 pixels on.

All of this uses only what detection read while you were connected anyway.
Facts that are missing or outside the fixed catalogs are left out, and a host
that was never detected is shown as a Server without services.

## Hosts view

![Hosts view with a card per saved host and the connection, host profile and notes of the chosen one beside them](https://github.com/bifrost0x/webssh/blob/main/assets/hosts.png?raw=true)

**Hosts** shows a card per saved host with its address, sign-in method, route
and detected services, and a **Connect** button. A missing key, jump host or
proxy is named on the card. **View → Compact view** shows the same values as
one row per host.

A click on a card opens the details beside the list: what runs after
connecting, the detected platform and the private notes, with **Connect** and
**Edit**. The editor opens there as well and asks before it discards changes.
Escape or the cross closes the details. On narrow screens the list and the
details take turns, and **Back to list** returns to the same host.

**Jump Hosts**, **SOCKS5 Proxies**, **SSH Keys** and **Passwords** name the
hosts that use each entry, so you see what a change affects.

## Favorites and groups

The host list provides:

- a Favorites section;
- named flat groups;
- an Ungrouped section;
- search by name, host, user, or group;
- collapsed group state in the browser;
- drag-and-drop ordering and movement between groups.

Groups are flat labels, not nested folders. Favorite profiles are promoted into
the Favorites section. Remove a profile from favorites before relying on normal
group ordering.

Moving the last profile out of a real group requires an explicit confirmation
because the empty group ceases to exist.

## Jump hosts

Jump hosts are saved separately so several target profiles can reuse one
bastion. Select the jump host while editing a profile.

Open **Hosts > Jump Hosts**, then choose **Edit** beside a saved entry to change
its name, address, port, username, authentication method, or stored-key reference.
Saving keeps the same Jump Host ID, so dependent profiles use the updated
configuration on subsequent connections. Existing SSH sessions are not restarted.
Passwords are never stored in plaintext in Jump Host records. Enter one when
connecting or select an explicitly saved password when the feature is enabled.
Changing the selected Jump Host in Quick Connect clears the previous bastion's
password.

**Cancel** asks before discarding a changed draft. Switching application views
retains the draft. If a save times out, check the saved list before editing or
adding again: a missing acknowledgement does not establish whether the write
succeeded. Deletion is blocked while saved profiles still reference the Jump
Host; update those profiles first.

Standalone **Quick SFTP** opens a saved host through its jump host as the
terminal does, with the host-key check and network policy for both hops: on
first contact it asks to trust the host key of the jump host and of the
target. A jump host with password sign-in uses the password saved for it;
without one, and always over plain HTTP where saved passwords are not used,
the connection dialog asks for the jump host password for this connection only. A jump host
that refuses to forward (for example `AllowTcpForwarding no` in its
`sshd_config`) is named in the error.

Use least privilege on the bastion and target. The presence of a jump host does
not bypass target network policy, session ownership, or host-key verification.

For bastion-only DNS names that cannot resolve locally, configure an exact
`PROXY_JUMP_REMOTE_DNS_ALLOWLIST`. Do not use wildcards.

## SOCKS5 proxies

Open **Hosts > SOCKS5 Proxies** to save a proxy once and reuse it for several
hosts. Enter a name, hostname or IP address, and port (default `1080`). Choose
**No authentication** or **Username and password**. Password login requires a
username of 1–255 UTF-8 bytes; the SSH target keeps its own username and
authentication method.

In the connection dialog or host editor, choose the proxy under **Route**.
A host uses one route: direct, one jump host, or one SOCKS5 proxy. Clear an
existing jump-host selection before choosing a proxy. Tailscale SSH uses its
own direct connection and cannot be combined with either route.

**Resolve host names through the proxy** is enabled by default. When internal
targets are blocked, only exact names in the administrator's separate
`SOCKS_REMOTE_DNS_ALLOWLIST` use remote DNS; other names must resolve locally to
an allowed address. See the [DNS decision table](SSH-Connections-and-Host-Keys#socks5-proxies)
before enabling this for a production instance.

Enter the proxy password when connecting, or explicitly assign a saved password
when password storage is enabled. Proxy records never contain passwords.
SOCKS5 sends its username and password unencrypted between WebSSH and the proxy;
use password login only over a trusted network or a separately protected path.
SSH authentication and traffic to the target remain encrypted, and target
host-key verification still applies.

Terminal sessions, their SFTP browsing and transfers, and terminal reconnects
retain the selected route. The session shows **via SOCKS5**. Overview
reachability checks contact only the proxy endpoint: a reachable proxy does not
prove that it can reach or authenticate to the target. A missing proxy requires
review, and a failed proxy never causes a direct connection attempt.

**Edit** keeps the proxy's ID; dependent hosts use its current configuration on
their next connection. Existing sessions are not restarted. **Delete** requires
confirmation and is blocked while saved hosts reference the proxy; the error
lists up to 20 affected host names and the total count. It is also blocked while
a persistent tmux session was opened through the proxy, because that session can
only be resumed over its original route; close the session first. If a save times out,
check the saved list before retrying because the write may already have succeeded.

SOCKS5 routes are unsupported in Automation runs or schedules. They cannot be
combined with Tailscale SSH or a jump-host chain. Standalone **Quick SFTP** opens
a saved host through its proxy or its jump host; a proxy or jump host with
password sign-in uses the password saved for it or one typed in the connection
dialog. Only SOCKS5 TCP CONNECT
with no authentication or username/password is supported; SOCKS4, HTTP CONNECT,
UDP, BIND and GSSAPI are not supported. WebSSH does not use `ALL_PROXY` or execute
`ProxyCommand`.

## Connection storage limits and recovery

Saved profiles, jump hosts and SOCKS5 proxies are limited per field, in number
and in stored size. Defaults permit 500 profiles, 100 jump hosts and
100 SOCKS5 proxies, 2 MiB per store, and 4 MiB combined across all three stores.
All changes share a per-user rate limit. A collection above those limits can
still be listed but cannot grow. To reduce it, use the recovery commands; they
also work while the server runs, but always need `--confirm-offline`. The first
lists the records without secrets, each with a selector; the second deletes
exactly the record of a selector:

```bash
webssh connection-store list \
  --username USER --kind profiles --confirm-offline
webssh connection-store delete \
  --username USER --kind profiles --selector SELECTOR --confirm-offline
```

Use `--kind jump-hosts` for jump hosts or `--kind socks-proxies` for SOCKS5 proxies.
The commands have their own size and record limits, checked before and after
parsing, and never print startup commands or unknown fields. Jump hosts and
SOCKS5 proxies that a profile still uses cannot be deleted. A selector depends on
the current position and content of its record, so repeated or truncated display
IDs cannot delete the wrong record; list again after every successful deletion.
No change may grow an oversized store. Stored key references must belong to the
same WebSSH account.

## Command library

![Command library with searchable command cards, operating-system filters and separate Favorites and Command Sets tabs](https://github.com/bifrost0x/webssh/blob/main/assets/commandlibrary.png?raw=true)

The command library stores named commands and optional operating-system scope:

- Linux
- macOS
- BSD
- Windows

Built-in commands additionally know the package manager or service manager
they belong to. The system selector beside the search narrows the list to one
system, for example *Debian / Ubuntu*: its package manager, its service manager
and the tools of its operating system. With an active session it starts on the
system of that host, including a choice made for the host in the session
panel; without one it shows every system. The editor of a command set has the
same selector above its library. A stored command remains text; review it
before sending it to a terminal.

**Commands** shows the library by topic, with the text of each command and a
button that copies it. The topics above the list narrow it and combine with the
search and the filters. A click on a command opens its details beside the list:
the exact text, its known effect, the required tool, and the command sets and
hosts that use it. Other parameters can be tried there; they change the preview, not
the saved command. With a connected session, **Insert into** puts the text at
its prompt, and nothing runs before you press Enter in the terminal. Favorites
have the same layout; a command set also shows its first steps and the hosts
that run it after connecting.

## Command sets

Command sets combine ordered steps. A step can reference a library command or
contain free text. Sets can be duplicated, reordered, assigned to profiles, and
launched for an active session.

For an interactive parameterized set, enter comma-separated parameter names
in the set editor and use **Add argument step**. Each step is a JSON array:
`["ls", "--", "{{path}}"]`. The example step adds `path` to the parameter names;
declare every other name you use yourself. Then enter its value when launching
from the active session's **Commands** panel. **Resolve preview** shows the full
POSIX command for that session. Review it, choose **Insert**, and press Enter in
the terminal to execute. Editing a value or changing sessions invalidates the
preview. Values are never saved with the set or in launcher preferences.

Parameters occupy a whole argument; `prefix{{path}}` and placeholders inside
shell source are unsupported. The executable must be fixed, and shell
interpreters and execution wrappers are unsupported. Values are quoted as POSIX
shell arguments, including empty values, quotes, dollar signs, and backticks.
The selected program still interprets its own arguments and options: use `--`
before a path where the program supports it. This mode requires a POSIX shell.
There are at most 20 unique parameter names (ASCII identifiers, 32 characters),
50 steps, and 64 arguments per step. Values are limited to 1024 characters,
with control characters rejected; the fully resolved command is limited to
4096 characters. Parameterized sets cannot run automatically on connect and
cannot mix argument steps with library or free-text steps. Existing literal
sets retain their original behavior.

![WebSSH command-set workflow from saved connections through ordered steps and profile assignment](https://github.com/bifrost0x/webssh/blob/main/assets/command-sets.gif?raw=true)

Profiles use an explicit startup mode:

- `none`
- one library command
- one command set
- free-text startup commands

Startup commands saved by 3.3 are migrated into this model.

The connection form exposes these modes under **Run after connecting** and
shows an exact preview before the SSH connection starts. Free text can remain
inside a set or be moved into the command library with **Save as library
command**. Library steps use the referenced command's current parameters by
default; an explicit override may replace them, including with an intentionally
empty value.

**Run commands with sudo** is opt-in for new command sets. WebSSH prefixes each
non-empty resolved command line unless it already starts with `sudo`; blank and
comment-only lines remain unchanged, and so do lines that continue the line
before (after a trailing backslash) and the body and end line of a
here-document. Existing command sets and sets created by
legacy conversion keep their saved behavior. WebSSH does not store or answer a
sudo password, so the remote account's normal prompt remains visible. The
resolved command text has a maximum 4096 characters.

Profiles and command sets can be created, inspected, updated, or deleted
without opening an SSH connection. A command set cannot be deleted while a
profile references it, and a library command cannot be deleted while a set or
profile references it. The interface identifies the references that must be
changed first.

After a new SSH connection succeeds, WebSSH resolves the latest referenced
definitions on the server. Command-set steps are joined with `&&` only between
steps. Line breaks and shell control flow inside a free-text step remain
unchanged. When a step ends with a here-document, the `&&` goes on the line of
its `<<` operator, so the document stays intact and the next step starts after
its end line. Reattaching to an existing persistent tmux session does not run them
again.

Profiles with free-text startup commands from earlier releases keep working.
They can be converted into a named set; the original startup commands stay
stored as a fallback.

## Managing the command library, favorites and sets

The Commands workspace and session sidebar use the same three areas:
**Library** (accent color, library symbol), **Favorites** (gold star), and
**Command Sets** (green tone, sequence symbol). Text labels identify every type;
colors are an additional cue. A favorite marks an existing command or set,
without creating a copy or changing how it runs. Favorites remain local to
this browser and account. Read-only library templates still require an own
copy before editing.

Set cards show the step count once. Search combines with the usage filter:
sets available on connect, or parameterized sets requiring manual launch.
The builder numbers steps in their actual order, supports drag handles and
up/down buttons, and shows a non-executing sequence preview. Argument steps
can be edited field by field; the JSON editor remains available. Invalid
JSON is retained for correction. On phones, the sequence appears before
the expandable library picker.

Saving in the main manager returns to its list. Editing from a connection
dialog returns to that dialog and retains the connection draft. Unsaved
changes require an explicit discard. Errors preserve the draft; if a save
cannot be confirmed, check the saved list before explicitly trying again,
since the previous save may already have succeeded.

## Commands in an active session

The focused session workspace shows the Library, Favorites or Command Sets
for the active terminal. Selecting **Insert** writes one visible, single-line
command to the terminal but does not press Enter, leaving the final review and
execution to the operator.

The Library is narrowed to the system of the host and sorted by topic:

- **System.** The selector above the topics shows the system WebSSH detected
  for the host, for example *Debian / Ubuntu (detected)*. Only commands for
  that system are listed: its package manager, its service manager and the
  tools of its operating system. If the detection is wrong or missing, choose
  another system or **All systems** there. The choice is remembered for that
  host in this browser; the first entry returns to the detection. A platform
  WebSSH cannot map to a system, such as a router OS, lists every command.
- **Topics.** Updates, Packages, Services, Logs, Disk and the other topics each
  list their commands. **Ready to use** holds combinations such as refreshing
  the package lists and upgrading in one line; **Single commands** holds the
  individual steps. Your own commands are under **My commands**.
- **Search.** A search covers every topic. Matches for other systems follow
  under **Other systems**, each marked with the system it belongs to.

Built-in commands that need root are inserted with `sudo`, in a combination
only the steps that need it. A session signed in as `root` gets them without.
The **Insert with sudo** control additionally prefixes any other entry without
changing the stored library entry. WebSSH does not store or answer a sudo
password; an interactive prompt remains in the terminal. Multiline entries are
not inserted through this active-session shortcut.

## Post-connect behavior

When a profile is assigned a post-connect action, WebSSH waits for the SSH
channel to become usable and then submits the selected command text or ordered
set. Use this only for commands that are safe to repeat after reconnect.
If the command text cannot be written to the shell, the connection fails with
"Connection failed" and a tmux session created for it is ended; a reattached
tmux session never receives the commands again.

Avoid embedding secrets in commands, profile names, or parameters. Command text
may appear in terminal output or session transcripts depending on remote shell
behavior.

## Data integrity

Profiles, jump hosts, SOCKS5 proxies, commands, command sets and settings
are stored in the SQLite database, and every change is one transaction.
WebSSH checks the database at every start and stops on damage instead of
starting with empty data.

## Practical organization pattern

For a larger homelab, use flat groups based on operational context:

- `Production`
- `Lab`
- `Network`
- `Storage`
- `Clients`

Use favorites for the small set of hosts accessed every day. Put shared
bastions in Jump Hosts rather than duplicating their configuration.

## Troubleshooting

### Import and export host metadata

Use **Import hosts** in the host manager to preview an OpenSSH configuration or
a WebSSH host JSON file. Select the hosts, supply missing SSH usernames, and
explicitly map stored keys and jump hosts before importing. Imports never
overwrite existing profiles: duplicate names or connection endpoints are
reported as skipped, making retries safe.

OpenSSH import accepts explicit `Host` aliases, `HostName`, `User`, `Port`, and
a single alias in `ProxyJump`. `IdentityFile` requests a stored-key mapping; its
path is never opened. Configuration is never executed or evaluated.

Each `Host` block with plain aliases becomes one row per alias. Settings that
only tune a connection, such as `ServerAliveInterval`, `IdentitiesOnly` or
`ForwardAgent`, are listed as not imported and do not block the host. A host
whose block uses anything else (`ProxyCommand`, `Include`, forwardings,
multi-hop expressions and other directives) is shown with the line and the
keyword and cannot be selected. Wildcard blocks, `Match` blocks and settings
before the first `Host` are skipped and listed under the warnings. If such a
block contains more than connection tuning, every host it may apply to is
blocked as well, so a host never silently loses a jump host, user or proxy
from a shared rule. Fix those hosts in a copy or add them manually.

Each import accepts up to 64 KiB and 100 hosts. **Export host metadata** excludes
passwords, private keys, local key paths, internal IDs and startup commands.
The mark **This host runs WebSSH** is not exported either: it describes this
installation, so set it again after an import where it applies.
It preserves authentication requirements and jump-host names, which must be
mapped again at import. Large exports download a ZIP containing bounded JSON
batches; extract it and import each JSON file separately. Metadata still
contains hostnames and usernames, so share it only with intended recipients.

SOCKS5 routes are not portable in this exchange format. Each affected host is
exported with `socks_route_omitted: true` and **SOCKS5 route not exported**;
proxy IDs and credentials are omitted. The import preview repeats the warning
and blocks that host, so it cannot silently become a direct connection. Recreate
the host and explicitly select an owned proxy instead. Raw `socks_proxy_id` or
inline proxy fields in an import are rejected. A `ProxyCommand` that invokes a
SOCKS client is still unsupported and is never evaluated.

### Profile launch still asks for a password

The profile needs a password for the target, jump host or SOCKS5 proxy, or the
selected stored key is unavailable. Passwords are not stored in profiles or
route records; explicitly saved passwords live in the separate encrypted store.

### A post-connect set did not run

Check the profile's startup mode, referenced command/set, remote shell state,
and whether the selected step requires interactive input.

### A group disappeared

Groups exist through profile labels. Moving the last profile out removes the
empty group after confirmation.

### A profile changed while dragging

The server verifies the expected source group before an atomic move. Reload and
retry when another browser changed the profile concurrently.

### A host changed in another window

The host editor remembers the version of the host it opened. If the host was
saved in another window or tab in the meantime, **Save** asks instead of
replacing that change: **Reload** shows the stored version in the editor,
**Overwrite** saves your form over it, and **Keep editing** leaves the form as
it is. A host deleted in another window is reported and your draft stays in
the form.

## Related pages

- [SSH Connections and Host Keys](SSH-Connections-and-Host-Keys)
- [Terminal and Persistent tmux Sessions](Terminal-and-Persistent-tmux-Sessions)
- [Data Storage and Persistence](Data-Storage-and-Persistence)
