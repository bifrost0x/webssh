# ADR 0013: Shared hosts

## Status

Accepted

## Date

2026-12-24

## Context

Every saved host belongs to one account. Two people who look after the same
server each need a login of their own on it, or pass a password around
outside WebSSH. The request was to let an account open the host of another
account without handing its credentials over, off by default, and with a way
back to the previous release.

## Decision

**A share is a reference, checked on every use.** It names the owner's host,
one recipient, the target it was given for (a digest over address, port and
user of every hop and the proxy) and an optional end. Nothing is copied: the
connection is resolved for the owner, with the owner's keys, saved passwords
and trusted host keys, all on the server.

`internal/sharing` owns the rules. It knows accounts, hosts and storage only
through interfaces that `cmd/webssh/wire_sharing.go` fills. A terminal opens a
shared host with the profile id `share:<id>`; whatever else the page asks for
(startup commands, tmux, containers, routes) is dropped, and the session
reports neither the owner's record ids nor their jump host.

A share stops when it is ended, when it expires, when the switch is off, when
the owner's account is locked or no longer admitted by its directory, and when
the host leads elsewhere. `webssh reset-password` removes all shares of the
account in the transaction that sets the password: whoever knew the old one may
have given them. Ending a share and the switch close open sessions at once;
the rest is found by a check every 30 seconds. A check that fails on storage
keeps a session until the next one, while a new connection is refused.

The recipient cannot trust a host key. An unknown or changed key is refused
until the owner accepts it, because the decision counts for the owner.

Giving a share needs a confirmation bound to this host and this recipient
(`host.share`). Ending one does not.

**Storage is additive.** The shares of an account are one value,
`host_shares`, in `settings_user`, and the switch is the policy
`hosts.sharing` in `settings_app`. Earlier releases ignore both keys and keep
them, backups carry them, and they go with the account. No schema changes.

## Alternatives considered

- **Copying the host to the recipient.** It spreads the secret over accounts,
  cannot be ended and goes stale with the next change.
- **Teams with shared vaults and roles.** A second ownership model beside the
  account, with migrations an earlier release refuses. Too much for
  installations with a handful of accounts.
- **A table of its own.** Cleaner to query, but the schema version of its
  owner keeps the previous release from starting on the data.
- **Letting the recipient accept host keys.** It would let one account decide
  which server another one trusts.

## Consequences

- A lookup by share id reads all shares. The number is bounded (100 per
  account) and connecting is rare.
- Recipients act as the same user on the host. The host's own logs show one
  user; only the audit log of WebSSH tells the accounts apart.
- Automation, persistent tmux sessions, SFTP without a terminal, SSH gateways
  and Tailscale SSH stay with the owner.
