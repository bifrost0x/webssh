# X-ray View

The X-ray view reads a connected server and shows which domain leads through
which web server to which container, and where that container keeps its data.
It is meant for the moment when a page is down or a server was set up long ago.

It is on by default. An administrator can turn it off.

## Turn it off

Turn off **X-ray view** in **Administration → Integrations**. The change needs
the administrator's confirmation and applies to all users. An installation
where it was turned off before keeps that choice after an update.

Users only ever read servers they are connected to, with the rights of their
SSH user. Every reading is written to the audit log.

## Open it

Beside an open terminal:

- **X-ray view** in the tool bar on the right, or in the session menu on a phone
- **Diagnostics → X-ray view**
- the search (Ctrl+K, in the terminal Ctrl+Shift+K), entry **X-ray view**

From a saved host:

- **X-ray view** on its card in the overview, in the details of the card and in
  the city map; the classic overview has the layers icon on each host
- **X-ray view** in the details of the host and in its **⋯** menu under **Hosts**

The map is read live, so it needs an open SSH session. Without one these say so,
connect to the host first, as **Connect** does, and open the map once the
session is there. WebSSH never connects for this on its own. Windows hosts have no button; the map needs a Linux server.

Opening the map reads the server; a reading less than a minute old is shown
again. While the map is open it reads nothing by itself: the time and age of the
reading stand in its head, and after five minutes the map says that the server
may have changed. **Scan again** repeats the reading. If the connection is lost,
the map stays, marked as past, and offers to connect again.

The result stays in the browser tab until the session and the map are closed and
is stored nowhere.

## What it shows

The map has four levels: domains and open ports, web server entries, containers
and programs, data. What belongs together stands in one column, so a domain can
be followed straight down to its container and its data. All entries of one web
server stand in one block, each with the port it leads to. A finding is named on
the block it is about. The line below the map explains the lines and colours in view.

A container that no domain leads to stands below the ports it is open on, and so
does a program of the server itself, such as a database. A port only the server
itself can use has no line from the network. The containers of one Compose
project stand side by side, each followed by what it needs.

The map does not need to know a program to show it. Its name comes from the
service manager or the process; where the server tells neither to the SSH user,
the map names the account that holds the port. Ports without any of these are
collected in a dashed block **Not visible**; one that answers on port 443 with a
certificate leaves it and stands among the web servers. A service that a user runs
in their own login carries the number of that account, as in `sync@1000`.
Programs that only use UDP stand in the list alone.

A level without a block is left out. If the server has no web server of its own,
for example because a proxy on another machine leads to its ports, the map starts
at the open ports. The domains stand in the map of the machine with the proxy.
A web server the map cannot read, such as Apache or one it has never heard of,
stands in its level with its ports and the words **Entries not read**. If it
answers on port 443, the domains in its certificate stand above it. Which of
them it serves, and where they lead, is not known then. Single files with settings that are
mounted into a container do not count as its data.

| Line | Meaning |
|---|---|
| solid | the target was found on the server, or the blocks belong together |
| dashed | the target is configured, but was not seen on this server |
| dashed, "Assumed" | the SSH user may not see who holds port 80 or 443, and the only web server found runs under the same account, or the account is root |
| dashed red | the target was found, but is not running |
| dashed grey, to a dashed block | the target or program could not be assigned |
| dashed beside the web server | a published port leads past the web server |
| dotted | a start dependency configured in Compose |

Choose a block to see what belongs to it and the file or label the entry was
read from. The list shows the same without the drawing and includes the open
ports. On a phone the list comes first. The details of an entry say how sure its
target is:

| Label | Meaning |
|---|---|
| Observed | the target of the entry was found on the server |
| Configured | it stands in the configuration, but was not found, lies on another machine, in a network several containers share, or behind a socket file whose directory belongs to that service |
| Ambiguous | several targets fit, so no line is drawn |
| Not readable | the configuration names the target in a way that cannot be resolved |

A path with `=` in front stands for that one path only, not for what is below it.

**What fails without this?** has two parts. *At least affected* follows from
recognised targets, mounted data and shared networks. *Probably affected* comes
from the start dependencies in Compose, which say nothing about later, and from
entries whose target is only inferred from the directory of a socket file.
Connections inside the programs are not visible.

## What it reports

- the target of a domain is stopped or was left out, or nothing listens there
- a container keeps restarting or reports itself unhealthy
- a database port is published on all addresses
- a container behind the web server can be reached past it
- several entries claim the same domain
- a certificate has ended, ends soon or belongs to another name; for programs
  whose configuration is not read, only their details show how long it is valid
- a container can control the container engine

"Nothing found" only covers what was read. **Sources read** lists every source
with its state, including what was missing: links in mounted directories,
directories for keys and files named like a password file are not read. An
include of one is listed there with its name.

## What it reads

- containers, networks and volumes through the `docker` command
- open ports and socket files from `ss` or `/proc/net`
- the names of running services and their directories below `/run` from
  `systemctl show`
- the files of nginx, Nginx Proxy Manager, NPMplus, Caddy and Traefik, and
  Traefik labels
- certificates, through the SSH connection from the server's own web server and
  from other programs on port 443
- the names of the accounts that hold open ports, from `/etc/passwd`, and the
  names of the processes in each service, from `/proc`

It does not write, uses no `sudo`, starts nothing in a container and installs
nothing. Environment variables of containers are not read. An SSH user who may
not use Docker still sees the web server and the open ports; the source is then
marked as not permitted. Do not add a user to the `docker` group for this: the
group amounts to root.

## Limits

- Without systemd or OpenRC, or with an `ss` from before 2020, an SSH user other
  than root only sees the accounts behind the ports of others. Containers in the
  network of the host then have no ports above them.
- Podman containers, Kubernetes, Swarm services and configurations kept only in Caddy's or
  Traefik's API are not read.
- WebSSH does not check whether a server can be reached from the internet.
  Firewalls and routers in front of it are not visible.
- Traefik options whose value is an argument of its own (`--configFile /x.yml`)
  are not read; write them with `=`. The source shows as incomplete.
- Containers opened through a Proxmox host are not read.
- Ten readings a minute per account, one at a time per server. At the same time
  two per account and four in all.
