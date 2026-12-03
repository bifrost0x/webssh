# ADR 0006: Capability-driven redesign, not a port

## Status

Accepted

## Date

2026-11-26

## Context

The Python backend of 3.3 and earlier contained years of fixes,
workarounds and structures that grew with the product. Translating it
module by module would have carried all of that into Go, including its
mistakes. What has to survive is what users and operators rely on, not how
the code is organised.

## Decision

The Go backend implements WebSSH's capabilities as users experience them.
The Python code was a source of behaviour and rules, never a template for
structure.

**External contracts stay compatible:**

- stored data and its formats (database, files in `DATA_DIR`, encrypted
  secrets, backups); migration is allowed, loss is not;
- documented configuration and environment variables;
- security-relevant behaviour (authentication, authorization, session
  lifetime and revocation, rate limits, audit);
- everything users see and use: pages, workflows, documented URLs and
  commands.

**Internal structure may be redesigned:** packages, internal APIs, and the
protocol between our frontend and the backend
([ADR 0005](0005-native-websocket-realtime-transport.md),
[ADR 0011](0011-http-api-and-cli-surface.md)). Where that protocol
changed, the frontend got a thin adapter per area.

**Old rules are not copied blindly.** Each rule of the Python release was
kept, fixed (the intent was right, the behaviour wrong or unsafe), dropped
(a workaround for a Python or library limitation, or unreachable), or
decided by the maintainer when it changed what users see or a security
property.

**User-visible changes are declared.** A change in behaviour that users or
operators can notice is listed in the upgrade notes
([Upgrading from 3.3](../wiki/Upgrading-from-3.3.md)). A change that is not
listed is a bug.

## Alternatives considered

- **Faithful port.** Lower design effort, but preserves accidental
  complexity and makes the Go code as hard to change as the Python code.
- **Rewrite from the documentation only.** Loses rules that exist only in
  code and tests, including security hardening.

## Consequences

- End-to-end tests and data compatibility tests are the acceptance oracle,
  not line-by-line equivalence. Differential tests replay answers recorded
  from the Python release (`internal/oracletest`).
- The package map is derived from capabilities
  ([architecture](../development/architecture.md)).
