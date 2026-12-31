# Servers for the X-ray view

Five Alpine containers with SSH, a container engine of their own and one kind
of web server each. Every server carries faults the map has to find.

| Server | Web server | Built-in faults |
|---|---|---|
| `docker-01` | Nginx Proxy Manager in a container | stopped target, database published on all addresses, container reachable past the web server |
| `web-01` | nginx on the system | port without a listener, two entries for one domain, certificate that ends soon, certificate for another name |
| `edge-01` | Traefik with labels and files | stopped target, container reachable past the web server, default certificate, engine socket in a container |
| `caddy-01` | Caddy | none: the map has to stay quiet |
| `pve-01` | nginx on the system | none; stands in for a Proxmox node: `pvesh` and `pct` are scripts, `docker-01` is its virtual machine 200. Change the states in `/srv/machines.json` |

```sh
./up.sh            # the servers
./up.sh --webssh   # with WebSSH on http://127.0.0.1:5055
./down.sh          # stops everything and removes its volumes
```

`up.sh` pulls the web server images once and keeps them in `runtime/images`.
The other services are stand-ins that only answer with their name. `runtime/`
is not versioned. It holds the password of the WebSSH account `admin`
(`runtime/password`), the key for the servers (`runtime/id_ed25519`) and their
host keys.

SSH users: `root`, `ops` (may use the engine) and `gast` on `web-01` (may
not).

The servers run privileged, because an engine inside a container needs it. Use
them on your own machine only; WebSSH is published on 127.0.0.1 and the servers
are not published at all.
