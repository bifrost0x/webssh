# Third-party Go forks

Code in this directory is maintained outside the main module. Each fork is
its own Go module under its upstream module path and is bound to this
directory by a `replace` directive in the root `go.mod`, so import paths
stay the upstream ones and local patches can be offered upstream unchanged.
The architecture tests (`internal/architecture/forks_test.go`) accept only
such replace directives and pin the module path, the license file, the
modules each fork may link and the fork packages WebSSH must not import.

## go-smb2

SMB 2/3 client for the SMB file backend (`internal/files/smb`).

| | |
|---|---|
| Upstream | <https://github.com/hirochachacha/go-smb2>, module `github.com/hirochachacha/go-smb2/v2` |
| Base | commit `7f69f65878329522ceb556435bdeb3cde6552656`, pseudo-version `v2.0.0-20261011164520-7f69f6587832`, module hash `h1:3YBr27iWTBRKqCbXCSFA7MQrgFOpzZr+Y0ffmErN6CA=` |
| License | BSD-2-Clause, `go-smb2/LICENSE`; notice repeated in `THIRD-PARTY-NOTICES` |
| Linked modules | `github.com/geoffgarside/ber`, `golang.org/x/crypto` (MD4 for NTLM) |
| Removed | `client`, `dfs` (follow DFS referrals), `user` (LSA lookups), with `internal/dfsc` |

The first commit of the fork copies the module zip of the base commit
unchanged, without upstream CI files, contributor tooling and bug-report
notes. Later commits change it in eight ways.

**Patch intended for upstream** (`patches/go-smb2-require-encryption.patch`, a
plain diff against the base commit; it applies with `git apply` and its
tests pass on an unchanged upstream checkout):

- `Dialer.RequireEncryption`: every request after session setup is
  encrypted and a plaintext response to it is refused. Dial fails with
  `ErrEncryptionUnavailable` right after NEGOTIATE when no cipher was
  negotiated, before any authentication message is sent, and after session
  setup when the session is guest or anonymous; anonymous credentials fail with
  `ErrCredentialsRequired` before a transport is opened.
- `Session.SecurityInfo`, `Share.Info`: negotiated dialect, cipher, signing,
  session and tree flags, DFS.
- `Share.OpenWith`: one CREATE with exact parameters, never following
  symbolic links.

**Removed for WebSSH only:** SMB over QUIC, Kerberos and compression. The
client offers no compression in NEGOTIATE, refuses a server that selects an
algorithm, and refuses compressed packets before decoding them. This takes
quic-go, go-krb5, go-crypt/x, google/uuid, lz4 and x/net out of the build.
The packages `client` and `dfs`, which follow DFS referrals to other
servers (the SMB backend refuses DFS), and `user` (LSA identity lookups
over RPC) are removed with `internal/dfsc` and the integration tests that
use them; the upstream `README.md` in `go-smb2` still describes them.

**Lab tests for WebSSH:** `go-smb2/lab_test.go` checks the patch against
the WebSSH test lab (`WEBSSH_SMB_LAB=<lab.json>`): encryption of every
message after session setup on Samba shares with and without required
encryption and on Windows Server, no compressed messages, refused empty
and wrong credentials. The integration suite takes `"require_encryption":
true` in the `conn` section of `client_conf.json`.

**Fix intended for upstream:** a bound channel whose receiver has failed is
retired as soon as the failure is recorded, not only once its transport is
closed. Before, a request that had already failed on the lost connection
could return while the channel was still selectable, so a following request
or `Session.BindChannel` could still pick it. Pinned by
`TestSessionChannelsRetireFailedConnectionBeforeTransportClose`.

**Hardening intended for upstream:** NTLM message signatures (the
mechListMIC of the server and the MAC of sealed messages,
`internal/ntlm/session.go`) are compared with
`subtle.ConstantTimeCompare` instead of `bytes.Equal`, as the SMB2 message
signatures already are. Pinned by
`TestSessionVerifyRejectsModifiedSignature` and
`TestSessionUnsealRejectsModifiedSignature`. The NTLM server, which only the
tests use, compares the response and the MIC of the client with `hmac.Equal`.

**Option for WebSSH:** `Dialer.DisableChannelBinding` keeps no reference
to the credentials in the returned `Session`, so the SMB password is not
held for the lifetime of an open source; `Session.BindChannel` then fails.
Pinned by `TestDialDisableChannelBindingDropsCredentials`.

**Test fixes:** two fake servers in the fork's tests accept CANCEL, which
the client sends for pipelined reads it no longer needs; upstream they fail
intermittently.

**Fuzz targets** for data from the server, in their own `fuzz_*_test.go`
files: `security` (descriptors), `internal/ntlm` (CHALLENGE),
`internal/spnego` and `internal/msrpc` (stubs and fragment reassembly).
`FuzzDecodeDescriptor` skips descriptors without any component: they
decode, but `Encode` refuses them (seed in `security/testdata`).

### Checks

CI job `security` in `.github/workflows/go.yml` runs in `go-smb2`:
`go mod tidy -diff`, `go mod verify`, gofmt, `go vet`, staticcheck,
govulncheck for linux/amd64 and linux/arm64, gosec and `go test -race ./...`. The fork's integration tests need a
`client_conf.json` (path in `SMB2_CLIENT_CONFIG`) with real servers and
skip without one; `acceptance.yml` runs them against the test lab, with
`SMB2_SKIP_DIRECTORY_SYMLINK_SUFFIX=1` for Samba, which does not resolve a
stored symlink in the middle of a path.

gosec runs without G115 (integer conversion): its findings in the fork are
the fixed field widths of the SMB2, NTLM and DCE/RPC wire formats, and the
decoders check offsets and lengths against the buffer before converting
them. Every other finding carries a `#nosec` annotation with its reason, for
example MD5, RC4 and MD4, which NTLM ([MS-NLMP]) requires. The annotations
are comments only. The one finding fixed in code is G409 in the NTLM server
(see the hardening above).

### Vulnerability tracking

govulncheck matches advisories by module path. Advisories filed for
`github.com/hirochachacha/go-smb2` (v1) do not name the v2 path, so they
never show up for this fork, even when the code is shared. Before every
release and on every rebase:

1. Search <https://pkg.go.dev/vuln/list> and the upstream issues for
   `go-smb2` (both `hirochachacha` and the `cloudsoda` fork, which shares
   much of the v1 code).
2. For each advisory, check whether the v2 code at the fork's base has the
   flaw, and record the result in the list below.
3. Fix flaws present in the fork with a test, and offer the fix upstream.

| Advisory | Affects | State in the fork |
|---|---|---|
| GO-2026-5051 | `Share.ReadDir` out-of-bounds read and panic on a malicious QUERY_DIRECTORY response; recorded for the v1 path without a fixed version | Not affected: the v2 directory decoders bound NextEntryOffset and FileNameLength (upstream PR #103). Pinned by `TestReaddirMalformedEntriesGO20265051` and upstream's decoder tests and fuzz targets. Checked 2026-11-26. |

### Rebasing onto a newer upstream commit

1. Download the new commit with `go mod download -json
   github.com/hirochachacha/go-smb2/v2@<commit>` and note version and hash.
2. Replace the content of `go-smb2` with the module zip, leaving out the
   same upstream files as before, and commit it unchanged.
3. Reapply the patch, the removals, the lab tests, the fix, the hardening,
   the `Dialer.DisableChannelBinding` option, the test fixes and the fuzz
   targets, one commit each, and regenerate
   `patches/go-smb2-require-encryption.patch` from the
   patch commit.
4. Run the SMB fork checks, the architecture tests and the lab tests, and
   update the table above, the base in this file and the vulnerability list.
