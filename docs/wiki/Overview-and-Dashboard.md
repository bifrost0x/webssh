# Overview and Dashboard

The overview is the start page of WebSSH: what is connected, what needs
attention and where to go next. Finding hosts in a network is described in
[Profiles, Jump Hosts and Commands](Profiles-Jump-Hosts-and-Commands#find-hosts-in-a-network).

## Phones, tablets and laptops

WebSSH has four layouts and picks one by the width of the window:

| Window | Layout |
|---|---|
| from 1440 px | The full workspace: navigation above, tabs, tools and status bar around the terminal |
| 1024 to 1439 px | The navigation is a narrow bar on the left; session tabs and tools share one row, so the terminal gets the space |
| Tablets, and windows from 768 px | The list of hosts or sessions is beside the content and can be hidden |
| Phones | One page at a time: **Hosts**, **Sessions**, **Files** and **More** in the bar at the bottom |

On phones and tablets a tap on a host connects. The information button opens its
page with the machines of a Proxmox host, the route, the system and the
services. The overview, automation, commands, hosts and keys and the account are
under **More**.

## Language

The interface is available in English, German (Deutsch), French (Français),
Spanish (Español), Vietnamese (Tiếng Việt) and Simplified Chinese (中文).
Choose the language under **Settings** or on the sign-in page; it changes
without a reload and is kept in this browser. Until one is chosen, the first
of these languages that the browser prefers applies, else English. English
is also the fallback for any text without a translation.

## Themes

Choose one of the thirteen built-in themes under **Settings > Preferences >
Theme**. **Customize a copy** opens a copy of the current theme with your own
colors for the interface and the terminal. The page shows every change at
once; **Save** puts the theme in use and lists it under **Your themes**.
**Edit** and **Delete** work on the custom theme in use.

Volt Mesh is the default. Up to 3.5.7 it was Glass Ops: the first start after
the upgrade moves accounts that still use Glass Ops to Volt Mesh, once. Every
other theme stays, also a copy of Glass Ops with your own colors, and Glass Ops
can be chosen again at any time.

Each built-in theme has its own moving scene on the sign-in page and behind the
heading of the overview: falling characters in Emerald Matrix, northern lights in
Arctic Ice, star trails over the observatory of Solarized Dark. It stops when it is out of view, after a minute without
pointer or keyboard input, and with your own background image. Browsers set to
reduced motion show the still image instead.

![Theme editor with color fields for the interface and the terminal and a terminal preview](https://github.com/bifrost0x/webssh/blob/main/assets/theme-editor.png?raw=true)

- Custom themes belong to your account, up to 20, and apply in every browser
  you sign in with.
- Text with a contrast below 4.5:1 to its background cannot be saved. Other
  weak colors are only pointed out.
- A copy stays light or dark like its original: copy Paper Ops or Letterpress
  for a light theme, any other for a dark one.
- Colours set under **Terminal appearance** take precedence in the terminal.

## Start page and dashboard

Under **Settings > Preferences**, choose **Overview** or **Workspaces** as your
start page. The preference belongs to your account and survives sign-out.
Overview remains the default. Direct links, such as Automation, keep their target.
Choose the dashboard or the classic overview independently in the same settings.

The dashboard shows the state of your saved hosts, open sessions and
automation at a glance:

- Status tiles for host readiness, open sessions, automation success over the
  last 14 days and reachability.
- A [city map](Profiles-Jump-Hosts-and-Commands#city-map) of where every server
  runs and how it is reached. **Classic** switches to a summary of the routes
  from WebSSH through direct routes and jump hosts to each host.
  **Open map** shows the complete topology; drag nodes there to arrange it.
  Arrangements are stored per account in this browser, separately for wide and
  narrow layouts, and are lost when browser storage is cleared.
- Host cards with platform, route and a readiness badge. Readiness comes from
  stored configuration only: unknown host keys, missing keys, changed saved
  passwords and missing jump hosts. Loading it never opens an SSH connection.
- On a Proxmox VE host, its running LXC containers as buttons that open them
  with one click, see [Machines of a Proxmox host](Profiles-Jump-Hosts-and-Commands#machines-of-a-proxmox-host).
- A list of items that need attention, an automation chart with the next
  scheduled run, a platform breakdown with detected services, and recent
  activity. Selecting a service shows the hosts that run it.
- With SMB enabled (`SMB_ENABLED`), a **Network shares** panel with the shares
  saved in Files: name, server and share, and whether a saved password is
  assigned. Selecting one opens it in Files through the same sign-in as there;
  with a saved password it opens with one click, otherwise Files asks for the
  password. The panel only lists what Files already knows and never connects
  on its own.

By default a click on a host in the **Infrastructure** panel, in the city map
or the classic view, selects it and shows its route. Under **Settings > Preferences > Clicking a
host on the map**, choose **Connects right away** to connect with that click
instead, or to switch to its open session. A machine that cannot be reached
from WebSSH, such as a switched-off container or a virtual machine that is not
saved as a host, is still selected so its card says why. The host cards keep
their own **Connect** button either way. The setting belongs to your account.

An open session or a recent connection counts for a saved host when address,
port, user and route match, compared as the server compares them: case, a
trailing dot and IPv6 spellings do not matter. A direct host and a host behind
a jump host with the same address are different hosts, and a session over a
route that is not saved matches no saved host.

### Platform and service detection

When a saved host connects, WebSSH reads a few fixed, read-only facts over a
separate SSH channel, only at connect time and normally at most once a week
per host (after a day when the greeting changed or the last probe failed):
the platform and its family from `/etc/os-release` and similar markers (for
example Proxmox VE and Backup Server, TrueNAS, Unraid, Synology, QNAP, OpenWrt,
pfSense), the virtualization kind, and known services from active systemd
units, fixed install paths and snaps. If the SSH user may already use Docker
or Podman without sudo, it also lists the image names of running containers
and maps known ones (for example Nextcloud, Home Assistant, Jellyfin, Immich,
Paperless, Grafana). Nothing is installed or changed, no command is run with
elevated rights, and only values that map to a fixed catalog or strict pattern
are stored with the host in WebSSH. Windows, MikroTik and Cisco hosts are
recognized from the SSH greeting of the connection only and are never probed. See
[Platform and service detection](Profiles-Jump-Hosts-and-Commands#platform-and-service-detection)
for the complete list of what is and is not collected.

Whether a restart is required and how many package updates are pending is
never checked automatically. Run the **Updates and restart status** workflow
template, or approve a schedule for it; the overview then shows a required
restart and pending security updates under **Needs attention** and on the host
cards, with the time of the run. Facts older than a week are no longer shown.
See [Automation](Automation#keep-restart-and-update-status-current).

Choosing a manual icon for a host turns the platform and service probes off for
it, which also suits keys restricted to a forced command. A role assigned to a
host does not.

![Overview in layout editing mode with move, width and hide controls on every panel](https://github.com/bifrost0x/webssh/blob/main/assets/dashboard-customize.png?raw=true)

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
directly, so they get no hint from it. A host behind a SOCKS5 proxy is
reported through the proxy: the check sends the proxy the three-byte SOCKS5
method offer and counts it as reachable only when the answer is SOCKS5. Checks follow the same network policy as SSH connections
(`BLOCK_INTERNAL_SSH`, `SSH_ALLOWED_INTERNAL_NETWORKS`); blocked destinations
are reported as blocked, not probed. A check covers at most 50 hosts, results
are reused for 60 seconds, and each account is rate limited. The last result
stays visible for up to 30 minutes after leaving or reloading the overview, as
long as the saved hosts are unchanged; showing it does not contact any host.

## Product tour

An optional eight-step tour introduces the overview, hosts, workspaces, files,
commands and automation after the first sign-in. Back and Next move between
the actual application views without connecting to hosts or executing
commands. Skipping closes it and is remembered for the account; **Get
started** on the last step completes it. Reopen it at any time from the
account menu with **Product tour**; **Documentation** in the same menu opens
this Wiki.

The last two steps show what is enabled on this instance in plain words, each
with a link to its documentation. The first-account registration shows as
closed, since an account exists once anyone sees the tour. Administrators can
expand **Details for administrators** for the variable and setting names
behind each line (`SMB_ENABLED`, `credentials_enabled` and so on). Only an
allowlisted set of yes/no values is shown: no environment secrets, host paths
or Compose contents. Process root status is not a statement about Docker
privileges, host mounts or remote SSH/sudo permissions. Administration links
are shown only to administrators when the admin panel is available.

## Recovery check and presets

The dashboard shows active sessions, favorites and recent hosts above its detailed panels; a new account sees its saved hosts there. The first-connection checklist tracks host configuration, authentication, host trust, the terminal and Files. It never connects on its own. Configuration readiness and TCP reachability are separate checks. A host marked as ready or reachable can still refuse your login or lack permissions. Existing classic and customized dashboard layouts remain available.

The command library shows a built-in template and its known effect separately. While you browse inspection commands, advanced commands stay available through search or All tasks. The impact hints apply to the exact template only: they do not check your own arguments or guarantee a safe result on the server.

Workspace presets store references to your own hosts and the pane layout. They store no credentials and replay no commands. After a portable restore, each account sees a reminder that opens Recovery check. Marking the steps as reviewed only dismisses that reminder; it does not verify the recovery or authorize any connection or schedule. See [Terminal and Persistent tmux Sessions](Terminal-and-Persistent-tmux-Sessions), [Saved Passwords](Saved-Passwords) and [Backup, Restore and Secret Rotation](Backup-Restore-and-Secret-Rotation) for details.
