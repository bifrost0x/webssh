# SSH Connections and Host Keys

WebSSH opens SSH connections from the server process to the target. The browser
does not connect directly to the SSH server.

## Connection methods

Open **Quick Connect**, type `user@host` into an empty workspace pane, or launch
a saved profile. A connection includes:

- hostname or IP address;
- SSH port, normally `22`;
- remote operating-system username;
- password, stored SSH key, or authorized Tailscale SSH mode;
- optional jump host or SOCKS5 proxy;
- optional persistent tmux selection;
- optional post-connect command or command set.

Connection passwords are not stored in profiles or audit logs. Stored private
keys are encrypted at rest and decrypted only when needed for authentication.

## SSH server MFA

SSH terminals support server `keyboard-interactive` challenges, including PAM
verification codes after password or key authentication. Connect normally and
answer each server prompt in the SSH authentication dialog. The first line of
the dialog names the host that asks, for example `Jump host: ops@bastion:22` or
`Target host: root@server:22`. It comes from WebSSH; everything below it is text
of that server. Check the line before you enter a code or password.

If the server does not accept the `password` method and its first prompt is a
single hidden question, WebSSH answers it with the password entered or saved
for that host, whatever the prompt says. Every other prompt is answered in the
dialog, which can include the password again.

Pending ordinary terminal connections count toward the existing SSH-session
limits. File background jobs keep their separate capacity.

Responses are masked, used once, and never saved in connection profiles. Cancel
closes the pending connection; unanswered prompts time out. This authentication
is separate from MFA for the WebSSH account and does not require enabling the
optional [Warpgate integration](#ssh-gateways-warpgate). Files connections without a terminal
(Quick SFTP) ask in the same way.

## SSH gateways (Warpgate)

The integration is disabled by default. An administrator enables
**Administration → Features → Warpgate / SSH gateway**. The setting applies
to all WebSSH users, is stored with the other application settings and needs
the normal administrator step-up to change. Reload open workspaces after a
change. Turning it off blocks new gateway terminal and Quick SFTP connections,
gateway profile changes and unfinished gateway logins, which end within a
second. Existing profiles are kept and established sessions stay open. The
server enforces the setting even when an older browser tab still shows it as
enabled.

Connect to an existing Warpgate SSH endpoint with an ordinary profile:

1. Enter the gateway hostname and SSH port.
2. Enter the exact Warpgate selector as the username, for example
   `alice@example.com:production`.
3. Choose **Password** or an existing **SSH key**. With Password, leave the
   password empty to start interactive authentication.
4. Answer additional authentication prompts. Browser approval links open only
   when clicked; return to WebSSH and continue after the approval.
5. Review any target host-key or access-approval prompt in the temporary
   gateway terminal.

No additional service, Compose setting or migration is required. Ordinary SSH
and jump hosts support interactive MFA prompts without the integration, and
Tailscale SSH keeps its own authentication path. A normal jump host may precede
a gateway terminal or Quick SFTP connection.

Boundaries:

- A validated `user:target` selector opts in to the gateway authentication
  path. It does not mark a server as trustworthy: the per-user host-key check
  of the gateway endpoint and the network policy still apply.
- The gateway controls access to its targets. WebSSH's network policy checks
  the gateway endpoint, not the destination behind it.
- Passwords, additional factors and approval answers are transient and never
  stored in profiles. Additional factors are answered explicitly; the password
  is never reused as a one-time code.
- Each interaction belongs to one WebSSH user, connection and request.
  Challenges are one-shot, deadlines and byte limits are enforced, pending
  gateway attempts count against the SSH session quota, and at most 64
  attempts wait for the browser at a time.
- Warpgate's own target host-key checks and approval policies stay in force;
  there is no automatic target host-key acceptance.
- Terminal setup needs a target with a PTY and a bounded `printf` exec probe.
  Only after the expected response and a successful exit does WebSSH run the
  normal terminal and tmux setup or startup commands.
- Quick SFTP uses a temporary PTY for the gateway prompts and a separate SFTP
  channel; targets that disable PTYs or allow only one channel are not
  supported on this path.
- Ticket secrets, `#` selectors, target discovery, gateway administration and
  non-SSH protocols are not supported.

The client is tested against Warpgate 0.30.6. It always tries the `none`
method first, which shows only in the gateway's log. Every prompt answer is
masked in the page. A gateway that asks for a password and then a one-time code
asks for both in the browser. A Warpgate user whose policy asks for the code
first can sign in only with a saved password, as in 3.3. Cancel closes an
unfinished gateway attempt; after the session has started, the ordinary
cancellation behavior applies.

## Stored SSH keys

WebSSH accepts RSA (1024 to 16384 bits, the range of `ssh-keygen`), Ed25519 and ECDSA private keys in
OpenSSH, PEM and unencrypted PKCS#8 form, and `ssh-mldsa44-ed25519` keys
(`ssh-keygen -t mldsa44-ed25519`, OpenSSH 10.6 or later) in OpenSSH form; the key
manager lists them as `MLDSA44-Ed25519`. Passphrase-protected OpenSSH and PEM
keys are decrypted once with the passphrase, which is never stored. DSA keys and
encrypted PKCS#8 are refused. WebSSH
generates a key only when you [switch a host from password to key](#switch-a-host-from-password-to-key). Uploading, replacing and deleting a key needs a
step-up confirmation. Each user's keys belong to their account only.

Private keys are stored sealed in the database with AES-256-GCM, under a key
derived from `SECRET_KEY` and the installation's key material. Keys migrated
from 3.3 that WebSSH cannot use (DSA, RSA below 1024 or above 16384 bits) are kept, marked as
unusable and named in the migration report.

`SECRET_KEY` is the root of this protection. Anyone with the secret, the
database and the key material can decrypt the keys. Preserve the secret during
updates and protect backups accordingly.

The key manager supports upload/import, rename, replacement, and deletion. It
shows the SHA256 fingerprint of each usable key, and **Copy public key** puts
its public key on the clipboard as one `authorized_keys` line, ready to add to
`~/.ssh/authorized_keys` on a host.

An `ssh-mldsa44-ed25519` key signs in only to servers that accept it (OpenSSH
10.6 or later, where `PubkeyAcceptedAlgorithms` includes it, as it does by
default). WebSSH releases before the one that added the key type list such a
key after a downgrade but refuse to connect with it ("The SSH key cannot be
used"); the other keys keep working.

## Switch a host from password to key

WebSSH can move a saved host from password to key sign-in:

1. Open **Hosts**. A host that signs in with a password shows **Password** as a
   marked button; press it. The host details, the actions menu and the **Share**
   dialog lead there as well. A short page explains the switch; **Let's go**
   starts it.
2. Enter the passwords that are not saved; they are used for this switch only.
   WebSSH creates a new key unless you choose **Use a key you already have**.
3. Press **Switch now** and, for a new key, confirm your identity.

WebSSH signs in with the password, adds the public key to
`~/.ssh/authorized_keys` of the account on the host and signs in once more with
nothing but the key. Only when that works does the saved host change. If a step
fails or you cancel, WebSSH removes the line and the new key again, and the
host keeps signing in with the password.

The new key is an Ed25519 key, or a 3072-bit RSA key for a host with **Allow
legacy SSH algorithms**. Its line ends with a comment that starts with
`webssh-`.

- The password on the host stays valid. WebSSH does not change the settings of
  the SSH server.
- The private key stays on the WebSSH server and cannot be downloaded. Portable
  backups do not contain SSH keys: after a restore, set the host to its password
  again and repeat the switch.
- A saved password that no other host uses can be deleted on the last page.
- Shares of the host keep working. An Automation schedule that uses the host
  needs a [new approval](Automation).
- On a host without a Unix shell, such as a router or Windows, WebSSH shows the
  line for you to add there and then tests the key.
- A host that asks for a second factor besides the key cannot be switched this
  way, nor can a host behind an SSH gateway or a Tailscale SSH host.

## Host-key trust

WebSSH uses persistent trust on first use (TOFU):

1. On the first terminal connection to a host identity, review the SHA-256
   fingerprint, key algorithm, host and port before authentication. Verify the
   fingerprint through a trusted channel, then explicitly choose **Trust and
   connect**. Only that exact negotiated key is saved for your account.
   Jump hosts and gateway endpoints require the same verification.
   Declining, cancelling, disconnecting or leaving the prompt unanswered for
   60 seconds closes the connection without authenticating or saving the key.
2. Later connections require the stored key to match.
3. A changed key is rejected instead of being silently accepted.

Standalone SFTP connections require an already trusted key. Connect through the
terminal to verify a new host first, or ask an administrator to provision a
verified global trust record. A simultaneous approval cannot overwrite a
conflicting stored key.

Trust is scoped to the relevant user or administrator-managed global store.
Users can inspect and delete their own trust records in the Security Center;
administrators can manage global trust and explicit revocation records.

**Personal SSH trust** also explains the effective keys for your saved SSH
profiles and jump hosts: fingerprint, algorithm, personal or global source,
overridden keys and revocations. This is a configuration snapshot, not a live
connection check. Global aliases and unrelated global hosts are not listed.
Personal keys take precedence for each algorithm; revocations in either store
block the matching key. Search and pagination keep larger target lists usable.

The personal management table remains available for entries with no saved
profile. Deleting a personal entry does not revoke the key: another personal
entry or global trust may become effective. Before deletion, the preview shows
the exact remaining fingerprints and sources for affected saved targets,
including remaining revocations. Unmatched aliases, hashes and other wildcard
matches are explicitly marked as unknown. No connection is opened and no global
inventory is disclosed. A changed trust store invalidates the preview and the
delete request requires a fresh review. Removing a revocation can allow a
previously blocked key again. Verify fingerprints before reconnecting.

## Add global host trust

Administrators can add a verified OpenSSH `known_hosts` record under **Settings →
Administration → SSH security → Global SSH trust**. The import accepts exactly one bounded
record, validates the hostname pattern and public key, requires action-bound
administrator Step-up, and returns only fingerprint metadata to the browser.

One way to collect a candidate record is:

```bash
ssh-keyscan -p 22 server.example
```

`ssh-keyscan` collects a key but does **not** prove its identity. Verify the
fingerprint through a separate trusted channel, for example with the server
owner, console, or configuration management, before importing it. You can
inspect a collected record with:

```bash
ssh-keygen -lf candidate_known_hosts
```

Paste one verified `hostname key-type base64-key` line into the Admin field.
Hashed hostnames, non-default-port tokens such as `[server.example]:2222`,
multi-host records, and `@revoked` records are supported. Duplicate records are
rejected. A different key for the same host token and algorithm must be
verified and the old record explicitly removed first.

Removing a global record also requires Step-up and affects every user who
depends on that global trust record. Per-user trust can still take precedence
for the same effective host identity.

## SSH authentication banners

An SSH server can send `SSH_MSG_USERAUTH_BANNER` during authentication. The SSH
protocol does not make this a true pre-authentication message; WebSSH shows it
after authentication completes. WebSSH therefore pauses immediately after
authentication and before it opens a target shell, jump-host forwarding
channel, tmux probe, or post-connect command.

The browser displays the bounded, control-character-sanitized text and requires
**Continue** or **Cancel connection**. Cancellation, browser disconnect, or a
60-second timeout closes the transport. The audit log records the user, target,
target/jump-host context, and accepted/declined/timed-out result. It deliberately
does not record the banner text, which is controlled by the remote server.

## Respond to a changed host key

Do not immediately delete the record and retry. A change may indicate:

- a legitimate server rebuild or SSH host-key rotation;
- DNS or IP reassignment;
- a load balancer reaching a different host;
- interception.

The error names the key type and SHA256 fingerprint the server (or the jump
host) presented, in the same format as the first-use prompt, followed by the
saved keys for that host. Compare the presented fingerprint out of band with
the system owner. Only then revoke the old record and reconnect; the first-use
prompt shows the fingerprint again before anything is trusted.

A key that is revoked for the host is refused the same way, and the error names
the presented key. Both refusals are written to the audit log as
`SSH_HOST_KEY_MISMATCH` or `SSH_HOST_KEY_REVOKED_PRESENTED`, and a newly trusted
key as `SSH_HOST_KEY_TRUSTED`.

## Key exchange and post-quantum protection

WebSSH offers `mlkem768x25519-sha256` first: a hybrid of the post-quantum
ML-KEM-768 and the classical X25519 exchange, the method OpenSSH uses by
default since 10.0. A session key agreed this way stays secret unless both
parts are broken, so traffic recorded today cannot be decrypted later by a
quantum computer alone.

Servers with OpenSSH 9.9 or later negotiate it unless their `KexAlgorithms`
setting leaves it out. Among common distributions that means Debian 13,
Proxmox VE 9, Ubuntu 26.04 and RHEL 10.1; Debian 12, Proxmox VE 8 and
Ubuntu 22.04 and 24.04 ship older OpenSSH releases. A system-wide crypto
policy can still remove it: in FIPS mode RHEL allows only the NIST hybrids,
which WebSSH does not implement. OpenSSH 8.5 to 9.8 offer only the older
hybrid `sntrup761x25519-sha512@openssh.com`, which the SSH library of WebSSH
does not implement; with those servers WebSSH uses a classical exchange,
usually `curve25519-sha256`. Update OpenSSH on those servers to get the
post-quantum exchange.

The status bar below the terminal shows **Post-quantum** next to `SSH` when
the connection uses the hybrid exchange; the identity line above the terminal
of a saved host shows the same word after the machine. Windows narrower than
1440 px have no status bar: there the tooltip of the session tab names it, and on
phones and tablets the bar above the terminal. The tooltips name the method, and the screen-reader name of the session tab says so. Through jump
hosts it reads post-quantum only when every hop uses the hybrid exchange: the
target's transport runs end to end through each jump host, but the login to a
jump host is protected only by that hop's own exchange. Sessions through an
SSH gateway such as Warpgate show no key exchange, because the gateway opens
its own connection to the backend and WebSSH cannot see how that one is
protected.

A session that uses a classical exchange shows a muted **Classical key
exchange** in the same places instead, in the spirit of the warning OpenSSH
10.1 prints. Its tooltip names the method and says that recorded traffic could
be decrypted later by a quantum computer and that the server may need an
update; through a jump host that uses a classical exchange it names the jump
host. It never interrupts the session. Gateway sessions and sessions whose
method is not known show neither.

For each saved host WebSSH keeps the key exchange of the last connection to
it: terminal sessions, file transfers and automation runs alike. It records
the target's method, whether every hop used the hybrid exchange, the
server's protocol and software version (for example
`SSH-2.0-OpenSSH_9.6p1`, without the free-text comment after it) and the
time. Quick connections without a saved
host and SSH gateway hosts are not recorded. An unchanged result is written
again at most once a day. The record stays with the host while its address,
user and route stay the same, and is not part of the host export. It does
not count against the user's connection storage limits: when a user's own
change needs the room, WebSSH drops the records, and stores a new one only
where it fits; otherwise the host's earlier record is removed, so that no
outdated record stays.
Administrators see how many hosts last used a classical exchange, grouped by
server version and without users or addresses, under
**Settings → SSH security → SSH key exchange** (see
[Administration, Audit and Diagnostics](Administration-Audit-and-Diagnostics#ssh-key-exchange-report)).

OpenSSH 10.6 added the hybrid signature `ssh-mldsa44-ed25519`, which
combines the post-quantum ML-DSA-44 with Ed25519. WebSSH signs with it when a
stored user key has this type (see [Stored SSH keys](#stored-ssh-keys)).
Signatures do not protect recorded traffic; they only make it harder to
impersonate a server or a user in an active attack at connection time.

WebSSH does not accept `ssh-mldsa44-ed25519` host keys yet: it neither
offers the algorithm nor saves such keys, and Global SSH trust and the
migration of a Python known_hosts file refuse them. Earlier WebSSH releases
reject a whole known_hosts store that contains such a line, so every
connection of its owner would fail after a downgrade. Servers that also have
a classical host key (Ed25519, ECDSA or RSA) present that one as before, so
hosts trusted earlier get no changed-key warning when their server adds an
`ssh-mldsa44-ed25519` key; a server that has only an `ssh-mldsa44-ed25519`
host key cannot be connected to. Keys of the experimental type
`ssh-mldsa44-ed25519@openssh.com` from OpenSSH 10.4 and 10.5 are not accepted
either, neither as host keys nor as user keys; generate them again with
OpenSSH 10.6 or later. The legacy algorithm setting does not change the
order: the hybrid exchange stays first.

### Require the post-quantum key exchange

By default WebSSH falls back to a classical exchange when a server does not
offer the hybrid one. **Require post-quantum key exchange** in the host editor
turns that fallback off for one saved host; the same switch in
Administration → SSH security turns it off for every connection of every user,
typed connections and Quick SFTP included. Both are off by default. A
connection requires it when either is on.

With the requirement WebSSH offers only `mlkem768x25519-sha256`, on the target
and on its jump host. A server that does not offer it is refused during key
exchange, before any password or key is sent, and the error names the hop
(target or jump host) and, when the server sent a readable one, its software
version, for example `OpenSSH_9.6p1`. Servers with OpenSSH 8.5 to 9.8 are
refused too: their `sntrup761x25519-sha512@openssh.com` is not implemented.

The requirement wins over **Allow legacy SSH algorithms**: the legacy setting
then adds no key exchange, only its ciphers, MAC and the `ssh-rsa` host key.

Through an SSH gateway such as Warpgate the requirement applies to the
connection to the gateway only. The gateway opens its own connection to the
backend; WebSSH cannot see or enforce how that one is protected. The
requirement does not change host keys, user keys or the HTTPS connection of
the browser.

Turning the requirement on does not close established sessions; it applies to
new connections and reconnects. Earlier releases keep the stored
values but ignore them, so after a rollback to such a release connections fall
back to a classical exchange again.

## Network and SSRF policy

`BLOCK_INTERNAL_SSH=true` blocks loopback, link-local, private, reserved, and
other unsafe destinations after DNS resolution. The production profile requires
this protection. `SSH_ALLOWED_INTERNAL_NETWORKS` re-admits explicitly listed
private networks without disabling it; loopback, link-local, multicast and
reserved addresses cannot be re-admitted.

The homelab profile defaults to false because private addresses are often the
intended targets. If untrusted users can access the instance, private-target
access turns WebSSH into a powerful network pivot. Isolate the instance or
enforce a reviewed target policy.

DNS results are validated. ProxyJump normally uses locally validated target
resolution. `PROXY_JUMP_REMOTE_DNS_ALLOWLIST` permits only exact hostnames that a
trusted bastion must resolve remotely. Entries are compared without case and
without a final dot; wildcards, IP literals and malformed entries never match and
are ignored with a warning at startup.

## Jump hosts

Save a jump host once and reference it from profiles. A jump host can have its
own hostname, port, remote username, and authentication method.

WebSSH opens the target through a bounded forwarding channel of the jump host.
The UI marks a connection as routed through the selected bastion. Editing a
saved Jump Host preserves its ID and changes the configuration used by dependent
profiles on subsequent connections; existing SSH sessions are not restarted.
Deletion is blocked while profiles reference it. Reassign or remove those
references before deleting the Jump Host.

## SOCKS5 proxies

Save a reusable proxy in **Hosts > SOCKS5 Proxies** and select it under the
host's **Route** settings. WebSSH first opens a policy-checked TCP connection to
that proxy, negotiates SOCKS5 CONNECT, then starts the normal SSH connection
through the tunnel. The proxy has no SSH host key. The target's canonical name
and port remain its host-key identity, including when a validated IP address is
sent through SOCKS. Trust prompts, changed-key rejection and revocation remain
unchanged.

The proxy endpoint follows `BLOCK_INTERNAL_SSH` and
`SSH_ALLOWED_INTERNAL_NETWORKS` exactly like a direct SSH destination. There is
no loopback exception: a local `127.0.0.1:9050` or `ssh -D` listener requires
`BLOCK_INTERNAL_SSH=false`, which is incompatible with the production profile.
Inside a container, `127.0.0.1` refers to that container, not the Docker host.

The proxy's **Resolve host names through the proxy** setting (`remote_dns`)
defaults to `true`. Target routing follows this table; local validation also
honors `SSH_ALLOWED_INTERNAL_NETWORKS` when internal addresses are blocked.

| Target | `remote_dns` | `BLOCK_INTERNAL_SSH` | Destination sent to the proxy |
|---|---|---|---|
| IPv4 or IPv6 literal | Either | `false` | The IP address |
| IPv4 or IPv6 literal | Either | `true` | The IP address only if network policy allows it |
| Hostname | `false` | Either | A locally resolved, policy-validated IP address |
| Hostname | `true` | `false` | The canonical hostname; no local DNS query |
| Hostname exactly in `SOCKS_REMOTE_DNS_ALLOWLIST` | `true` | `true` | The canonical hostname; no local DNS query |
| Other hostname | `true` | `true` | A locally resolved, policy-validated IP address; failure rejects the connection |

`SOCKS_REMOTE_DNS_ALLOWLIST` is separate from
`PROXY_JUMP_REMOTE_DNS_ALLOWLIST`: permission to use a bastion's DNS does not
grant permission to use a SOCKS proxy's DNS. Both lists match exact canonical
hostnames, not suffixes; wildcards and IP literals are invalid. A SOCKS allowlist
entry applies to that target name through any otherwise allowed saved proxy,
not to a single proxy ID. Review which proxies your users can reach.

Remote DNS is an explicit trust decision. WebSSH cannot inspect the target IP
chosen by the proxy, so its local private-address policy cannot constrain that
resolution. Allow only names and proxy networks you trust; leave the allowlist
empty if this delegation is not acceptable. The proxy's returned bound address
does not grant network-policy permission. Remote-DNS allowances and private
network exceptions are audited.

SOCKS username/password authentication is unencrypted on the WebSSH-to-proxy
connection. Use it only on a trusted network or over a separately protected
transport. The target's SSH credentials and session remain encrypted end to
end; the proxy can still observe the requested destination. Proxy passwords are
entered for a connection or explicitly saved in the encrypted
[password store](Saved-Passwords), never in profiles or proxy metadata.

Terminal sessions and their SFTP channels share the tunnel. Reconnects resolve
the saved proxy again from the current user's store. Failed or missing proxies
never fall back to direct SSH. Overview checks test only the proxy endpoint,
not target reachability, SSH authentication or host trust.

Automation does not support SOCKS routes. Standalone Quick SFTP opens a saved
host through its SOCKS5 proxy or its jump host, like the terminal; a proxy or
jump host that signs in with a password uses the password saved for it or one
typed in the connection dialog. SOCKS cannot
be combined with a jump host or Tailscale SSH. Only SOCKS5 TCP CONNECT with no
authentication or username/password is supported; `ProxyCommand`, environment
proxy variables, SOCKS4 and HTTP CONNECT are not connection mechanisms here.

## Connection ownership

Every live SSH session is owned by one WebSSH user. Realtime input, resize,
disconnect, SFTP, diagnostics, and transfer operations authenticate the browser
session and verify resource ownership.

Terminal output goes only to the realtime connections of the owning user.
Lock, deletion, logout, and LDAP revalidation close that user's sessions.

## Capacity and rate limits

Defaults:

- 10 concurrent SSH sessions globally;
- 5 per user;
- 10 SSH or quick-connect attempts per minute per user;
- 12 temporary SSH/SFTP connections globally;
- 3 temporary connections per user.

WebSSH runs as one process per data directory; these counters live in that
process and start over after a restart.

## Troubleshooting

### Connection times out

Check DNS, routing, firewall rules, target port, jump-host reachability, and the
container network. Confirm the target is not blocked by network policy.

### Authentication fails

Verify the remote username and selected method. For keys, check the public key
is installed for that remote user and the private-key format is supported. For
a jump host, distinguish bastion authentication from target authentication.

### The authentication banner closes the connection

Choose **Continue** within 60 seconds only after reviewing the remote policy.
Cancelling, closing the browser connection, or leaving the prompt unanswered
fails closed before a shell or startup command is opened.

### Host key is rejected

Review the trust record and verify the new fingerprint. Do not disable host-key
verification.

### Connection closes while idle

`SESSION_TIMEOUT` defaults to 1800 seconds and closes idle SSH sessions. A tmux
session may keep the remote shell alive for later reattachment even though the
WebSSH transport closed.

## Related pages

- [Profiles, Jump Hosts and Commands](Profiles-Jump-Hosts-and-Commands)
- [Terminal and Persistent tmux Sessions](Terminal-and-Persistent-tmux-Sessions)
- [Security Model and Hardening](Security-Model-and-Hardening)
