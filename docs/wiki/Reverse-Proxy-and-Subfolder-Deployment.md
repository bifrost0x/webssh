# Reverse Proxy and Subfolder Deployment

WebSSH uses regular HTTP routes plus one WebSocket per browser tab at
`<APPLICATION_ROOT>/ws` (subprotocol `webssh.v1`). A reverse proxy must preserve
the public origin, pass the `Origin` header through and support connection
upgrades. Socket.IO and its `/socket.io/` path are gone since 3.4; rules
written for that path must cover `/ws` instead.

## Required application settings

For one trusted proxy layer:

```bash
CORS_ORIGINS=https://ssh.example.com
SESSION_COOKIE_SECURE=true
TRUSTED_PROXIES=1
TRUSTED_PROXY_CIDRS=127.0.0.1/32
```

`TRUSTED_PROXY_CIDRS` lists the networks or addresses of the proxies whose
forwarding headers WebSSH accepts. Set it whenever `TRUSTED_PROXIES` is above
0: without it WebSSH trusts the forwarded headers of every direct client and
warns at every start. In a chain (CDN, then nginx), list every proxy; the first
address outside the list counts as the client.

`TRUSTED_PROXIES` is the number of trusted forwarding layers, not a Boolean.
Keep the WebSSH backend reachable only through those layers. With the homelab
Compose file, publish the port as `127.0.0.1:5000:5000` (proxy on the same host)
or remove `ports:` and attach the proxy to the WebSSH network; otherwise clients
can bypass the proxy and set `X-Forwarded-For` themselves.

WebSSH logs one warning per process when traffic contradicts the setting:

- requests carry `X-Forwarded-For` or `Forwarded` while `TRUSTED_PROXIES=0`:
  all clients share the proxy address, so one client can use up the sign-in
  limit of everybody and audit logs show only the proxy;
- a request from a non-loopback address arrives without `X-Forwarded-For`
  while `TRUSTED_PROXIES` is set: something reached the port directly.

A client can trigger either warning itself, so treat it as a hint to check the
deployment, not as proof of a misconfiguration.

WebSSH holds at most 4096 HTTP connections at once, WebSockets included, and
at most 1024 from one client source (an IPv4 address or an IPv6 /64). At
either bound a new connection closes the longest idle keep-alive connection;
when none is idle, a new connection of a source at its bound is refused.
Proxies in `TRUSTED_PROXY_CIDRS` are not bound per source, and with
`TRUSTED_PROXIES` above 0 and no CIDRs no source is. A proxy that WebSSH does
not know (`TRUSTED_PROXIES=0`) counts as one client.

## Nginx at the domain root

Pass the browser's Host header unchanged, including a non-default port
(`$http_host`, not `$host`). With `CORS_ORIGINS=*`, realtime connections are
accepted only from the address the browser used for WebSSH; if the proxy
rewrites Host, set `TRUSTED_PROXIES` and forward `X-Forwarded-Host`.

Set `X-Forwarded-Host` in the proxy as below. Without that line nginx passes
on whatever `X-Forwarded-Host` the client sent, and with `TRUSTED_PROXIES` set
WebSSH would read the client's value. `ALLOWED_HOSTS` and the first-account
rule check both `Host` and `X-Forwarded-Host`, so a proxy that rewrites
`Host` to its upstream name needs that name in `ALLOWED_HOSTS` too.

Each uploaded file is one request. nginx refuses bodies above 1 MiB with
`413` unless `client_max_body_size` allows them; keep it at least at
`MAX_UPLOAD_SIZE` (5 GiB by default, `5g` below). If you lower or raise
`MAX_UPLOAD_SIZE`, change the proxy too. `proxy_request_buffering off` passes
the upload on while it arrives instead of storing it on the proxy first. A
proxy that refuses an upload answers before WebSSH sees it; the file manager
then says that a proxy refused the size, and the nginx error log has
`client intended to send too large body`.

```nginx
location / {
    proxy_pass http://webssh:5000;
    # At least MAX_UPLOAD_SIZE (5 GiB by default); uploads stream.
    client_max_body_size 5g;
    proxy_request_buffering off;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

## Traefik at the domain root

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.webssh.rule=Host(`ssh.example.com`)"
  - "traefik.http.routers.webssh.tls.certresolver=letsencrypt"
  - "traefik.http.services.webssh.loadbalancer.server.port=5000"
```

Traefik sets no request body limit unless a `buffering` middleware with
`maxRequestBodyBytes` is attached; keep that at least at `MAX_UPLOAD_SIZE`
or leave it out. Traefik 3 allows 60 seconds for reading a whole request,
body included (`respondingTimeouts.readTimeout` of the entry point). A 5 GiB
upload takes about 46 seconds at 1 Gbit/s and longer on any slower link.
Raise it on the entry point WebSSH uses, for example
`--entrypoints.websecure.transport.respondingTimeouts.readTimeout=0` (no
limit) or a duration that covers your largest upload.

## Caddy at the domain root

```caddyfile
ssh.example.com {
    reverse_proxy webssh:5000
}
```

Caddy sets no request body limit by default. If the site uses
`request_body { max_size … }`, keep it at least at `MAX_UPLOAD_SIZE`.

Nginx Proxy Manager and other proxies in front of WebSSH have their own body
limit (in Nginx Proxy Manager, `client_max_body_size` in the advanced
configuration of the proxy host). Cloudflare limits request bodies through
its proxy by plan (100 MB on Free and Pro); larger uploads through a
Cloudflare tunnel or proxied name fail there, whatever WebSSH allows.

## Apache at the domain root

Apache httpd 2.4.47 or newer can proxy HTTP and WebSocket upgrades through
`mod_proxy_http`. Enable `mod_proxy`, `mod_proxy_http`, `mod_headers`, and
`mod_ssl`, then use a TLS virtual host such as:

```apache
<VirtualHost *:443>
    ServerName ssh.example.com

    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/ssh.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/ssh.example.com/privkey.pem

    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    ProxyPass "/" "http://127.0.0.1:5000/" upgrade=websocket
    ProxyPassReverse "/" "http://127.0.0.1:5000/"
</VirtualHost>
```

Older Apache versions require `mod_proxy_wstunnel` and an explicit WebSocket
rule. Prefer a supported 2.4.47+ release so HTTP and upgrade traffic share the
same mapping.

## Serve WebSSH under a path prefix

For a public URL such as `https://server.example.com/webssh`, configure:

```bash
APPLICATION_ROOT=/webssh
TRUSTED_PROXIES=1
TRUSTED_PROXY_CIDRS=127.0.0.1/32
CORS_ORIGINS=https://server.example.com
SESSION_COOKIE_SECURE=true
```

The reverse proxy must strip `/webssh` before forwarding the request and send
the original prefix as `X-Forwarded-Prefix`.

### Nginx subfolder

```nginx
location /webssh/ {
    proxy_pass http://webssh:5000/;
    # At least MAX_UPLOAD_SIZE (5 GiB by default); uploads stream.
    client_max_body_size 5g;
    proxy_request_buffering off;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /webssh;
}
```

The trailing slash in both `location` and `proxy_pass` is intentional.

### Traefik subfolder

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.webssh.rule=Host(`server.example.com`) && PathPrefix(`/webssh`)"
  - "traefik.http.middlewares.webssh-strip.stripprefix.prefixes=/webssh"
  - "traefik.http.middlewares.webssh-prefix.headers.customrequestheaders.X-Forwarded-Prefix=/webssh"
  - "traefik.http.routers.webssh.middlewares=webssh-strip,webssh-prefix"
  - "traefik.http.services.webssh.loadbalancer.server.port=5000"
```

### Caddy subfolder

```caddyfile
server.example.com {
    handle_path /webssh/* {
        reverse_proxy webssh:5000 {
            header_up X-Forwarded-Prefix /webssh
        }
    }
}
```

### Apache subfolder

Use Apache httpd 2.4.47+ with `mod_alias`, `mod_proxy`, `mod_proxy_http`,
`mod_headers`, and `mod_ssl`. This is a complete TLS virtual host; replace the
hostname and certificate paths for your installation:

```apache
<VirtualHost *:443>
    ServerName server.example.com
    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/server.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/server.example.com/privkey.pem

    ProxyRequests Off
    ProxyPreserveHost On
    ProxyAddHeaders On
    ProxyTimeout 3600
    RequestHeader unset X-Forwarded-For
    RequestHeader set X-Forwarded-Host "server.example.com"
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Forwarded-Prefix "/webssh"

    RedirectMatch permanent "^/webssh$" "/webssh/"
    ProxyPass "/webssh/" "http://127.0.0.1:5000/" upgrade=websocket timeout=3600
    ProxyPassReverse "/webssh/" "http://127.0.0.1:5000/"
</VirtualHost>
```

Apache adds the directly connected client address after removing untrusted
incoming forwarding values. This example assumes one proxy layer. Do not add
another catch-all `ProxyPass "/"` from the root example to this virtual host.

### HAProxy subfolder

This example terminates TLS at HAProxy and forwards to one WebSSH instance.
Use the application settings above and a PEM containing the certificate chain
and private key at the configured path. HTTP/1.1 carries the WebSocket upgrade
through the same backend:

```haproxy
global
    maxconn 1024

defaults
    mode http
    timeout connect 5s
    timeout client 60s
    timeout server 60s
    timeout tunnel 1h

frontend webssh_https
    bind :443 ssl crt /etc/haproxy/certs/server.example.com.pem alpn http/1.1
    acl webssh_bare path /webssh
    acl webssh_path path_beg /webssh/
    acl has_query query -m len gt 0
    http-request redirect code 308 location /webssh/?%[query] if webssh_bare has_query
    http-request redirect code 308 location /webssh/ if webssh_bare !has_query
    http-request deny deny_status 404 unless webssh_path
    default_backend webssh

backend webssh
    http-request set-header X-Forwarded-For %[src]
    http-request set-header X-Forwarded-Host %[req.hdr(Host)]
    http-request set-header X-Forwarded-Proto https
    http-request set-header X-Forwarded-Prefix /webssh
    http-request set-path %[path,regsub(^/webssh/,/)]
    server webssh 127.0.0.1:5000
```

`set-path` changes only the path; query strings remain intact. Do not replace
the complete URI or route WebSocket upgrades through a different prefix
mapping. Forwarding headers are
overwritten because this example has exactly one trusted proxy layer.

For `/tools/webssh`, replace every `/webssh` prefix in the selected example
and set `APPLICATION_ROOT=/tools/webssh`. `CORS_ORIGINS` remains the public
origin without a path. `/webssh-other` is not part of `/webssh/`.

Start validation with one WebSSH instance and keep the existing cookie and
authentication settings. A working health check alone does not establish that
the authenticated WebSocket works.

These configurations must be syntax-checked against the installed proxy version
and verified with the authenticated checks below before deployment. References:
[Apache ProxyPass](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#proxypass)
and [HAProxy configuration manual](https://www.haproxy.com/documentation/haproxy-configuration-manual/latest/).

## Containerized proxy

When the proxy runs in Docker:

1. Attach WebSSH and the proxy to a private shared network.
2. Remove public port publishing from WebSSH.
3. Proxy to `webssh:5000` over the private network.
4. Set `TRUSTED_PROXIES` to the real number of trusted layers.

Do not publish `5000:5000` in parallel with the HTTPS proxy. That would allow
clients to bypass TLS and possibly the trusted-proxy boundary.

## WebSocket symptoms

If login works but terminal activity disconnects or never starts:

- confirm HTTP/1.1 on the upstream connection;
- confirm `Upgrade` and `Connection` forwarding;
- inspect the browser network request to `<prefix>/ws`;
- confirm that the proxy passes the `Origin` header; an upgrade without it is
  refused with 403;
- check that the proxy timeout accommodates long-lived connections;
- verify that the prefix is applied consistently for HTTP and the WebSocket;
- verify `CORS_ORIGINS` exactly matches the browser-visible origin, including
  the scheme and non-default port.

## Trusted client addresses

WebSSH uses forwarded addresses only within the configured proxy trust depth
and only when the direct peer is inside `TRUSTED_PROXY_CIDRS`. Forwarding values
it cannot use (an unparsable address, a scheme other than http or https, a host
or prefix with path characters) are ignored and logged once. The `Forwarded`
header is not used.
An incorrect value can either record the proxy address instead of the client or
trust attacker-supplied forwarding headers. Prefer a simple topology and keep
the backend network private.

Within that depth WebSSH also trusts `X-Forwarded-Host` and
`X-Forwarded-Prefix`, which form the address used for redirects and the
realtime origin check. The outermost proxy must set or remove these headers
itself, never pass through values a client sent.

## Post-quantum TLS

Terminal output, typed passwords and file transfers cross the TLS connection
between browser and proxy. Current Chrome, Edge, Firefox and Safari releases
offer the hybrid key exchange `X25519MLKEM768`; the proxy decides whether it
is used. Without HTTPS there is no protection on this path at all.

- **Caddy and Traefik** use it by default in current releases (Caddy since
  2.10). A `curves` option in Caddy or `curvePreferences` in Traefik
  replaces the default list; remove it or add `X25519MLKEM768`.
- **Nginx, HAProxy and Apache** use it by default when linked against
  OpenSSL 3.5 or later, as the current official container images are. The
  distribution packages of Debian 12 and Ubuntu 22.04 and 24.04 use older
  OpenSSL releases and do not offer it. A system-wide crypto policy or an
  explicit `ssl_ecdh_curve`, `curves` or `SSLOpenSSLConfCmd Curves` setting
  can remove it. Remove such a line only once the proxy runs with OpenSSL
  3.5 or later: older releases reject the unknown group name and the proxy
  fails to start.

Check the result with an OpenSSL 3.5 or later client, which offers the hybrid
first:

```bash
openssl s_client -connect ssh.example.com:443 -brief </dev/null 2>&1 | grep -E 'Negotiated|Temp Key'
```

`Negotiated TLS1.3 group: X25519MLKEM768` means the hybrid is in use. A line
such as `Peer Temp Key: X25519, 253 bits` means a classical exchange, as does
the same result from an older OpenSSL client, which does not offer the
hybrid. To test only the hybrid, add `-groups X25519MLKEM768`; the handshake
then fails if the proxy does not support it.

In the browser, the Security tab of the Chromium developer tools shows the
key exchange of the page as `X25519MLKEM768`; Firefox shows the key
exchange in the Security tab of a request in its network monitor.

## Validation

```bash
curl -I https://ssh.example.com/
curl -fsS https://ssh.example.com/health
curl -fsS https://ssh.example.com/ready
```

For a subfolder:

```bash
curl -I https://server.example.com/webssh/
curl -fsS https://server.example.com/webssh/health
curl -fsS https://server.example.com/webssh/ready
```

Complete the check in a browser by logging in, opening a terminal, resizing it,
and transferring a small file.

### Authenticated transport diagnostics

Log in normally, then inspect the browser Network panel for the public path
`/webssh/ws` (or your configured prefix). The request should receive
`101 Switching Protocols` with the subprotocol `webssh.v1`. In the same browser,
`/webssh/api/realtime/status` answers `{"success":true,"authenticated":true,…}`.
An anonymous request is rejected with 401: WebSSH requires an authenticated
session before it accepts the upgrade. `/webssh/socket.io/` answers 410; a page
that still asks for it comes from 3.3 and needs a reload.

For a failed request, record the status, sanitized response text, transport,
timestamp, and matching server/proxy log event. A 404 can indicate a prefix
mapping error; a 403 a missing or foreign `Origin`; a 401 a missing session; a
503 maintenance or too many rejected connections. None of these codes alone proves the cause. Do not share
cookies, authorization headers, credentials, session IDs, or unredacted HAR files.

Check password, configured second factors and identity providers, session expiry
and return to the original page, terminal input/resize, upload/download, idle
connections and reconnect. Compare HTTP and WebSocket scheme, host, prefix, and
client address. Record the WebSSH revision and proxy configuration with results.
