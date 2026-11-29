# ADR 0001: Go for the backend

## Status

Accepted

## Date

2026-11-26

## Context

Up to 3.3 the backend was a Python/Flask application. It needed 23 direct
and about 50 locked Python packages plus system libraries (OpenLDAP, SASL,
OpenSSL), and the container image carried a full Debian userland with a
steady stream of scanner findings that had no fix. The goals were fewer
dependencies, a smaller and harder image and full feature parity with
stronger security.

The real risks of WebSSH are logic errors in authentication, authorization
and session handling, not memory corruption in parsers of untrusted binary
formats.

## Decision

The backend is written in Go, as a new implementation rather than a port
([ADR 0006](0006-capability-driven-redesign.md)). It replaces the Python
release in one step; existing data is migrated once on the first start
([ADR 0007](0007-legacy-data-migration.md)).

- HTTP, TLS, X.509 and the cryptography WebSSH needs are in the standard
  library. Direct dependencies stay at a handful of modules
  ([ADR 0004](0004-dependency-policy.md)).
- SSH comes from `golang.org/x/crypto/ssh`, maintained by the Go team.
- The binary is built without cgo for linux/amd64 and linux/arm64, the
  platforms of the image.
- Data races are found with `go test -race` in CI, parsers we write
  ourselves are fuzzed, and our code does not use `unsafe`.

## Alternatives considered

- **Rust.** Stronger memory and race safety, but a typical web stack pulls in
  100 to 300 crates, partly with C or assembly, and SQLite and TLS bring C
  toolchains to every target. The SSH, SFTP, LDAP and SMB libraries are
  smaller community projects. Rejected: it contradicts the dependency goal,
  and its type system does not prevent the authorization errors that matter
  here.
- **.NET AOT, JVM.** Heavy runtimes without better SSH or SMB libraries.
- **Node or Bun.** Large dependency trees, the problem we want to remove.
- **Zig.** No ecosystem for SSH, SMB, LDAP or WebAuthn.

## Consequences

- SMB support is weak in every candidate language. WebSSH uses a patched
  fork of go-smb2 (`third_party/go-smb2`).
- Toolchain patch releases carry security fixes; `go.mod` follows the
  current toolchain and CI runs `govulncheck`.
