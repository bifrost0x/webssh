# Contracts

This page describes the contracts between the Go packages and between the
server and the browser: the principal, the error model, the realtime
protocol, step-up, the HTTP edge and sessions. The package layout is in
[architecture.md](architecture.md). Signatures are documented in the Go
packages; this page explains the rules that hold across them.

The catalogs of error codes, realtime message types and step-up actions
below are checked against the code by `go test ./internal/architecture`: a
code, type or action that exists on one side only fails the test, and so
does a different HTTP status or message direction.

## Rules for contracts

- Interfaces are declared by the consumer and use only standard library
  types, foundation types and types of packages the consumer may import. A
  provider satisfies them structurally and never imports the consumer;
  `cmd/webssh` connects the two.
- Test doubles live in packages whose name ends in `test` (`principaltest`,
  `protocoltest`, `storetest`, `backuptest`, `filestest`).
- A change to a contract updates this page in the same commit.

## Principal

`internal/principal` says who acts. The transports validate the session
and put a `principal.Principal` (user id, session id, user name,
administrator flag, recovery flag) into the request context and into the
context of every realtime handler. Capabilities read it with
`principal.Require`; they never parse cookies or tokens.

- `Require` fails with `authentication_required` without a principal and
  with `forbidden` for a recovery session. Only factor repair uses
  `RequireAllowingRecovery`.
- Authorization uses the user id; the user name is for display and audit.
- `principal.Revocation{SessionID, UserID, Reason}` announces an ended
  session. Reasons are stable strings (`logout`, `revoked_by_user`,
  `password_changed`, `factor_changed`, `account_locked`, `role_changed`,
  `expired`, `recovery_ended`). An empty session id is an account-wide
  revocation: a lock, deletion or MFA reset of an account without a
  session left. `role_changed` is only a close reason of realtime
  connections; a demotion publishes no revocation.

## Errors

`internal/fault` is the one error model. A capability returns a
`*fault.Error` (possibly wrapped) for every failure a user should see;
the transports map errors only through `fault.Status`.

- An empty message uses the code's default text. Messages never contain
  secrets, remote-supplied text, paths or internal identifiers. An
  unclassified error becomes `internal` with the default text, and the
  transport logs the cause.
- Error text never becomes a message: transport files of capabilities
  (`http.go`, `http_*.go`, `realtime.go`) do not call `Error()`
  (architecture test). The exception is
  `internal/realtime/protocol/route.go`, which sends the error of
  `Validate()`; validators return fixed texts and never include request
  values.
- HTTP JSON errors have the shape
  `{"success": false, "code": "<code>", "error": "<message>"}` with the
  status from the catalog. Realtime errors are the `err` member of a
  `result` message: `{"code", "message", "retry_after_ms", "details"}`.
- `details` is optional and carries facts the page acts on, for example
  `requires_confirmation` for a host move, `usages` for a refused delete,
  `passphrase_required` for a key upload, `recovery_leaves` for an SMB
  save, `hop`, `key_type` and `fingerprint` (SHA256) of the key a host
  presented for `host_key_changed`. Like messages, details never hold
  secrets, remote text or paths.
- One answer leaves the catalog on purpose: a wrong password or code on
  the administrator step-up routes is `403 {"code": "invalid_value"}`,
  written by `internal/auth/stepup/http.go`.
- Every route of the HTTP route catalog has a handler; a route nobody
  registered stops the start. Removed routes answer 404 like unknown
  routes.

### Error codes (general)

| Code | HTTP status | Default message |
|---|---|---|
| `auth_banner_declined` | 400 | The login banner was declined. |
| `auth_failed` | 502 | Authentication failed. |
| `authentication_required` | 401 | Sign in to continue. |
| `backpressure` | 503 | The connection did not keep up. |
| `busy` | 409 | Another operation is in progress. |
| `channel_in_use` | 409 | The terminal channel is already in use. |
| `channel_rejected` | 502 | The host refused the session. |
| `conflict` | 409 | The change conflicts with the current state. |
| `connection_cancelled` | 400 | The connection was cancelled. |
| `csrf_expired` | 400 | The page has expired. Reload it and try again. |
| `duplicate_name` | 409 | This name is already in use. |
| `forbidden` | 403 | You are not allowed to do this. |
| `host_key_changed` | 502 | The host key has changed. |
| `host_key_not_accepted` | 502 | The host key was not accepted. |
| `host_key_revoked` | 502 | The host key is revoked. |
| `in_use` | 409 | The item is still in use. |
| `interaction_required` | 502 | The host asks for input that cannot be answered here. |
| `internal` | 500 | An internal error occurred. |
| `invalid_dismissed` | 400 | The acknowledgement list is invalid. |
| `invalid_layout` | 400 | The overview layout is invalid. |
| `invalid_request` | 400 | The request is invalid. |
| `invalid_value` | 400 | A value is not allowed. |
| `jump_forwarding_refused` | 502 | The jump host does not allow forwarding to this host. |
| `last_factor_required` | 409 | At least one second factor must remain. |
| `maintenance` | 503 | The server is in maintenance mode. |
| `mfa_restart` | 400 | The sign-in has expired. Start again. |
| `no_common_algorithm` | 502 | No common SSH algorithm. |
| `not_available` | 501 | This function is not available on this server. |
| `not_found` | 404 | Not found. |
| `post_quantum_unavailable` | 502 | The host does not offer the post-quantum key exchange this connection requires. |
| `precondition_failed` | 412 | The data has changed. Reload and try again. |
| `quota_exceeded` | 413 | Connection storage quota exceeded. |
| `rate_limited` | 429 | Too many attempts. Try again later. |
| `recovery_required` | 403 | Add a replacement factor or turn off MFA to continue. |
| `socks_auth_failed` | 502 | SOCKS5 proxy login failed. Check the username and password. |
| `socks_auth_rejected` | 502 | The SOCKS5 proxy does not accept username and password login. |
| `socks_auth_required` | 502 | The SOCKS5 proxy requires a username and password. |
| `socks_connection_refused` | 502 | The target refused the connection through the SOCKS5 proxy. |
| `socks_host_unreachable` | 502 | The SOCKS5 proxy cannot reach the target host. |
| `socks_network_unreachable` | 502 | The SOCKS5 proxy cannot reach the target network. |
| `socks_not_allowed` | 403 | The SOCKS5 proxy does not allow this connection. |
| `socks_protocol_error` | 502 | The SOCKS5 proxy sent an invalid response. |
| `socks_proxy_failure` | 502 | The SOCKS5 proxy reported a general failure. |
| `socks_proxy_unreachable` | 502 | The SOCKS5 proxy could not be reached. |
| `socks_timeout` | 504 | The SOCKS5 proxy did not respond in time. |
| `socks_ttl_expired` | 504 | The connection through the SOCKS5 proxy timed out. |
| `socks_unsupported` | 502 | The SOCKS5 proxy does not support this request. |
| `ssh_input_backpressure` | 503 | The terminal is not accepting input right now. |
| `ssh_input_too_large` | 413 | The input is too large. Written by the page only, before it sends terminal input above the limit; the server never answers it. |
| `ssh_protocol_error` | 502 | The SSH connection failed. |
| `step_up_failed` | 403 | The confirmation failed. |
| `step_up_required` | 403 | Confirm your identity to continue. |
| `storage` | 500 | The overview settings could not be saved. |
| `storage_error` | 500 | The data could not be stored. |
| `tailscale_route_restricted` | 403 | This target is on the tailnet and requires Tailscale SSH. |
| `target_blocked` | 403 | The network policy does not allow this target. |
| `timeout` | 504 | The connection timed out. |
| `too_large` | 413 | The request is too large. |
| `unavailable` | 503 | The service is unavailable. |
| `unknown_type` | 400 | Unknown message type. |
| `unreachable` | 502 | The host could not be reached. |
| `validation_error` | 400 | The data is invalid. |
| `version_unsupported` | 400 | Reload the page to use the current version. |

### Error codes (files, transfers and saved passwords)

| Code | HTTP status | Default message |
|---|---|---|
| `PERMISSION_DENIED` | 403 | Permission denied for this file operation. |
| `CONFLICT` | 409 | A file or folder already exists at the destination. |
| `NOT_FOUND` | 404 | The requested file or folder was not found. |
| `TIMEOUT` | 504 | The file operation timed out. |
| `CANCELLED` | 409 | The operation was cancelled. |
| `SOURCE_UNAVAILABLE` | 404 | The file source is no longer available. Reconnect and try again. |
| `SOURCE_CHANGED` | 409 | The source changed during the operation. Try again. |
| `LIMIT_EXCEEDED` | 413 | The transfer exceeds the configured limit. |
| `ATOMIC_REPLACE_UNAVAILABLE` | 409 | Safe overwrite is unavailable for this destination. |
| `TRANSFER_UNAVAILABLE` | 500 | The transfer could not be completed. |
| `UNSUPPORTED_OPERATION` | 400 | This file source does not support the operation. |
| `METADATA_CHANGED` | 409 | The file changed. Reload and try again. |
| `OPERATION_FAILED` | 502 | The file operation failed. |
| `OUTCOME_UNKNOWN` | 502 | The outcome of the operation is unknown. Reload to check. |
| `MODE_MISMATCH` | 409 | The permissions were not applied as requested. |
| `UNSAFE_PATH` | 409 | A folder on this path can be changed by another user. Permissions are not changed. |
| `EXPIRED` | 409 | The preview has expired. Start again. |
| `EDIT_CONFLICT` | 409 | The file changed since it was opened. |
| `EDIT_ENCODING_UNSUPPORTED` | 400 | The text cannot be saved in the file's encoding. |
| `EDIT_METADATA_UNSUPPORTED` | 409 | The file's owner or special permissions prevent a safe save. |
| `SAVE_OUTCOME_UNKNOWN` | 502 | The outcome of the save is unknown. Reload to check. |
| `FILE_TOO_LARGE` | 413 | The file is too large. |
| `FILE_BINARY` | 415 | Binary files cannot be shown as text. |
| `SMB_RECOVERABLE_REPLACE_REQUIRED` | 409 | Saving this file needs a recoverable replace. Confirm to continue. |
| `SMB_RECOVERABLE_REPLACE_FAILED` | 502 | The file could not be replaced; the original was restored. |
| `SMB_RECOVERY_REQUIRED` | 502 | The save outcome is uncertain. Check the recovery files. |
| `SHARE_UNAVAILABLE` | 404 | The SMB share is unavailable. |
| `AUTHENTICATION_REQUIRED` | 502 | The SMB server requires valid credentials. |
| `OPERATION_UNAVAILABLE` | 502 | The SMB server does not support this operation. |
| `IDENTITY_UNAVAILABLE` | 502 | SMB object identity is unavailable. |
| `REPARSE_POINT_REJECTED` | 403 | Reparse points are not supported. |
| `CONNECT_CANCELLED` | 400 | The SMB connection was cancelled. |
| `CONNECTION_FAILED` | 502 | The SMB connection failed. |
| `QUOTA_EXCEEDED` | 409 | Too many SMB connections are open. |
| `RUNTIME_SHUTTING_DOWN` | 503 | The server is shutting down. |
| `TARGET_NOT_ALLOWED` | 403 | The SMB target is not allowed. |
| `ENCRYPTION_REQUIRED` | 502 | The SMB server does not offer the required encryption. |
| `DIALECT_REQUIRED` | 502 | The SMB server does not support SMB 3.1.1. |
| `https_required` | 403 | Saved passwords require HTTPS. |
| `credentials_disabled` | 403 | Saved passwords are turned off. |
| `invalid_intent` | 409 | The confirmation has expired. Start again. |
| `preview_changed` | 409 | The target changed. Review it and try again. |
| `credential_in_use` | 409 | The saved password is still assigned. |
| `vault_locked` | 423 | The saved password changed. Start again. |
| `invalid_targets` | 400 | The target is invalid. |
| `credential_target_changed` | 400 | The target changed since the password was assigned. |
| `credential_missing` | 400 | No saved password is assigned. |
| `credential_unreadable` | 400 | The saved password cannot be read. |
| `credential_unavailable` | 400 | The saved password is unavailable. |
| `storage_limit` | 400 | The storage limit is reached. |
| `replacement_confirmation_required` | 400 | Confirm the replacement of the assigned password. |
| `confirmation_required` | 400 | Confirm the target to continue. |
| `vault_missing` | 400 | There is no legacy vault to import. |
| `vault_unreadable` | 400 | The legacy vault cannot be read. |
| `vault_unlock_failed` | 400 | The passphrase is wrong. |
| `invalid_passphrase` | 400 | The passphrase is invalid. |
| `invalid_schedule` | 400 | The schedule is invalid. |

### Error codes (operation)

| Code | HTTP status | Default message |
|---|---|---|
| `action_unconfirmed` | 503 | The action could not be confirmed. |
| `deployment_locked` | 409 | The setting is controlled by the deployment configuration. |
| `out_of_range` | 400 | A value is out of range. |
| `ldap_validation_in_progress` | 503 | Directory session validation is in progress. |

### Error codes (automation runs)

| Code | HTTP status | Default message |
|---|---|---|
| `host_key_required` | 409 | Verify the host key in an interactive connection first. |
| `unsupported_target` | 400 | This host cannot be used for automation. |
| `key_unavailable` | 400 | The SSH key of a host cannot be read. |

### Error codes (schedules)

| Code | HTTP status | Default message |
|---|---|---|
| `disabled` | 403 | Automation is turned off. |

## Realtime protocol

`internal/realtime` is the endpoint, `internal/realtime/protocol` the
schema `webssh.v1` ([ADR 0005](../adr/0005-native-websocket-realtime-transport.md)).

**Endpoint.** `GET {APPLICATION_ROOT}/ws`, WebSocket subprotocol
`webssh.v1`. `{APPLICATION_ROOT}/socket.io/` answers 410. The upgrade
checks the origin (same origin, plus `CORS_ORIGINS`) and the session
cookie; there are no unauthenticated upgrades.

A page that reconnects names its previous connection with
`?replaces=<connection_id>` (from `hello`). The server ends that
connection, if it belongs to the same account, before it accepts the new
one: no frame that arrives on it later is handled. While a frame is still
being handled the upgrade waits up to 10 seconds and then answers 503.
`hello` announces this with `replaces: true`.

**Envelope.** Every text frame is `{"v":1,"t":<type>,"id":<id>,"p":<object>}`.
The client sets `id` on requests that want a result; it is echoed in the
`result` message. Server events carry no `id`. Types match
`[a-z0-9._-]{1,64}`, ids `[A-Za-z0-9:._-]{1,128}`.

**Strict decoding.** Envelopes and payloads are decoded with
`encoding/json/v2` and refused on unknown members, member names that differ
in case, duplicate members at any depth, trailing data, invalid UTF-8 or
lone surrogates, a version other than 1 and a payload that is not an
object. An invalid envelope closes the connection with 4002; an invalid
payload is answered with `invalid_request`. Payload types therefore
declare every member the page sends.

**Result.** `{"v":1,"t":"result","id":<id>,"p":{"ok":true,"p":<object>}}`
or `{"ok":false,"err":{…}}`. Handlers return `fault` errors; the
dispatcher converts them.

**Routes.** Capabilities export `Routes() []protocol.Route` from
`realtime.go`, built with `protocol.Handle[Req, Resp](type, Spec,
handler)`. `Spec` holds the payload limit (default 4 KiB), `Async`, the
timeout (default 30 s), `Mutates` and the rate limit key. The payload is
decoded and validated before the handler runs.

**Binary frames.** A 14-byte big-endian header `kind u8 | flags u8 | ch u32
| seq u64`, then data. Kinds: 1 output (server to client), 2 input (client
to server), 3 cumulative ack. Output flags: 1 reset, 2 replay. Input
flag: 1 want ack, answered with `terminal.input_ack`. An ack releases
output credit only for frames the server has written to the socket; the
part of an ack beyond the newest frame sent is ignored. The client allocates
channels `1 … 2^31-1`; higher channels belong to the server and are used
only by the end-to-end build.

Input sequences start at 1 per channel and attachment. The server accepts
frame `s` only when it equals the next expected sequence `e`. When it
refuses `e` (rate limit, full queue) it sends one
`terminal.input_rejected {ch, iseq: e, code, retry_after_ms}` and drops
every frame until `e` arrives again; the client resends from `e`. The
largest input frame is `SSH_INPUT_MAX_BYTES`, which the page also receives;
a larger frame closes with 4002.

**Close codes.**

| Close code | Meaning | Client |
|---|---|---|
| 1013 | connection limit reached; the reason starts with `connection_limit_user:` or `connection_limit_server:` | retry with backoff |
| 4001 | no common schema version; reason `supported: webssh.v1` | reload, no retry |
| 4002 | malformed frame or envelope | retry with backoff |
| 4003 | session ended, revoked or never valid; the reason is the revocation reason or `session_ended` | sign in again, no retry |
| 4004 | the account lost administrator rights the connection holds (`role_changed`); the session stays valid | retry; the new connection has the current rights |
| 4008 | slow consumer | retry with backoff |
| 4503 | maintenance or shutdown; reason `session_check_failed` when a session check failed for another reason than an ended session (for example a locked database) | retry with backoff; the new upgrade authenticates again |

A browser cannot read the status of a refused upgrade. After repeated
failures the page asks `GET {APPLICATION_ROOT}/api/realtime/status`,
which answers 401 without a valid session and otherwise 200 with
`authenticated`, `recovery`, `schema` and `subprotocols`.

**Session revocation.** A revocation takes effect at once:

1. The session service publishes one revocation per ended session after
   the change is committed and before the revoking call returns.
   Revocations written by another process (an administrator command such
   as `webssh reset-password`) are read from the revocation journal every
   second.
2. A connection is registered under its session before the endpoint checks
   the session a last time and sends `hello`, so a revocation in between is
   never lost.
3. On a revocation every connection of the session is cancelled and closed
   with 4003. For `logout`, `password_changed`, `factor_changed` and
   `account_locked` the terminal also ends every terminal session of the
   account.
4. Before every message whose `Spec` has `Mutates` set, the dispatcher
   checks the session again; a failure closes with 4003 (or 4004 when only
   administrator rights were lost) and the handler does not run.
5. A periodic re-check catches expiry.

A demotion is not a revocation: it ends no session, and no terminal except
Tailscale SSH ones. Its write transaction drops the account's step-up grants
for administrator actions, and after the commit the account's administrator
connections close with 4004; the page reconnects without administrator
rights. Unless `TAILSCALE_SSH_ALLOWED_WEBSSH_USERS` lists the account, its
Tailscale SSH terminals end as well (`terminal.closed` with the reason; a
tmux session stays on the host and opening it again checks the right), and
`terminal.attach` to a Tailscale SSH session checks the right as
`terminal.open` does (`forbidden`).

**hello.** The first message of every connection carries the user, the
schema and the account's restorable and detached persistent (tmux)
terminal sessions. After a reconnect the page ends every terminal it had
open that `hello` no longer lists as restorable with the page event
`ssh_disconnected` and the reason `Session not restored after reconnect`
(`static/js/realtime-shim.js`).

**Page events.** The page keeps its event names; the realtime adapters in
`static/js/realtime-*.js` map them to the message types below. The last
column names the page event of each type.

### Message types (connection)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `hello` | server | `internal/realtime` | `Hello` | `connected`, `ssh_session_restored` |
| `session.keepalive` | client | `internal/realtime` | `Empty` | `keep_alive` |

### Message types (terminal)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `terminal.open` | client | `internal/terminal` | `TerminalOpen` → `TerminalOpened` | `ssh_connect` → `ssh_connected` / `ssh_error`; `tmux_recreated` says that the tmux session to reattach was gone and an empty one was started |
| `terminal.cancel` | client | `internal/terminal` | `TerminalCancel` | `ssh_connect_cancel` |
| `terminal.discard_late` | client | `internal/terminal` | `SessionRef` | `ssh_discard_late_connection` |
| `terminal.attach` | client | `internal/terminal` | `TerminalAttach` → `TerminalAttached` | internal on reconnect and reload |
| `terminal.detach` | client | `internal/terminal` | `ChannelRef` | – (tab closed without ending the session) |
| `terminal.close` | client | `internal/terminal` | `SessionRef` | `ssh_disconnect` |
| `terminal.resumable` | client | `internal/terminal` | `SessionRef` → `TerminalResumable` | `tmux_resumable` |
| `terminal.resize` | client | `internal/terminal` | `TerminalResize` | `ssh_resize` |
| `terminal.rename` | client | `internal/terminal` | `TerminalRename` | `save_session_name` |
| `terminal.closed` | server | `internal/terminal` | `TerminalClosed` | `ssh_disconnected` |
| `terminal.timeout_warning` | server | `internal/terminal` | `TerminalTimeoutWarning` | `session_timeout_warning` |
| `terminal.resync_required` | server | `internal/terminal` | `TerminalResync` | `ssh_output_resync_required` |
| `terminal.input_rejected` | server | `internal/terminal` | `TerminalInputRejected` | error ack of `ssh_input` |
| `terminal.input_ack` | server | `internal/terminal` | `TerminalInputAck` | ack of `ssh_input` |
| `prompt.host_key` | server | `internal/terminal` | `PromptHostKey` | `ssh_host_key` |
| `prompt.banner` | server | `internal/terminal` | `PromptBanner` | `ssh_auth_banner` |
| `prompt.closed` | server | `internal/terminal` | `PromptClosed` | `ssh_host_key_closed` |
| `prompt.answer` | client | `internal/terminal` | `PromptAnswer` | `ssh_host_key_decision`, `ssh_auth_banner_decision` |

### Message types (hosts)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `hosts.profile.list` | client | `internal/hosts` | page payload | `list_profiles` → `profiles_list` |
| `hosts.profile.save` | client | `internal/hosts` | page payload | `save_profile` → `profile_saved` |
| `hosts.profile.delete` | client | `internal/hosts` | page payload | `delete_profile` |
| `hosts.profile.organize` | client | `internal/hosts` | page payload | `update_profile_organization` |
| `hosts.profile.move` | client | `internal/hosts` | page payload | `move_profile` |
| `hosts.jump.list` | client | `internal/hosts` | page payload | `list_jump_hosts` |
| `hosts.jump.save` | client | `internal/hosts` | page payload | `save_jump_host` |
| `hosts.jump.delete` | client | `internal/hosts` | page payload | `delete_jump_host` |
| `hosts.socks.list` | client | `internal/hosts` | page payload | `list_socks_proxies` |
| `hosts.socks.save` | client | `internal/hosts` | page payload | `save_socks_proxy` |
| `hosts.socks.delete` | client | `internal/hosts` | page payload | `delete_socks_proxy` |

### Message types (switch to key sign-in)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `hosts.key_setup.run` | client | `internal/keysetup` | `KeySetupRun` → `KeySetupDone` | `start_key_setup` |
| `hosts.key_setup.cancel` | client | `internal/keysetup` | `KeySetupCancel` → `Empty` | `cancel_key_setup` |
| `hosts.key_setup.step` | server | `internal/keysetup` | `KeySetupStep` | `key_setup_step` |

One request does the whole switch and is answered when it is over. The host
is changed last, after a connection with nothing but the key; a run that fails
or is cancelled before that removes the line it added and the key it created.
If the line cannot be removed, the error carries `key_left_on_host: true`.
Without `key_id` the server creates a key, which needs a step-up grant for
`key.upload`. An account has one run at a time. The passwords and the prompts
(`prompt.*`) are those of `terminal.open`, with `request_id` as the request of
the prompts.

### Message types (notes)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `notes.get` | client | `internal/hostops` | `Empty` → `Note` | `get_notepad` → `notepad_data` |
| `notes.save` | client | `internal/hostops` | `NotesSave` → `Note` | `save_notepad` |

`Note` carries the stored `revision` (0 without a note). A `notes.save`
with `revision` replaces the note only at that revision, otherwise it fails
with `EDIT_CONFLICT`. Without `revision`, as pages loaded before the member
existed send it, the note is replaced unconditionally. A page whose
`revision` is refused as `invalid_request` (a server without the member)
saves without it for the rest of the connection.

### Message types (keys)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `keys.list` | client | `internal/vault` | page payload | `list_keys` → `keys_list` |
| `keys.upload` | client | `internal/vault` | page payload, plus `step_up` and `passphrase` | `upload_key` |
| `keys.rename` | client | `internal/vault` | page payload | `rename_key` |
| `keys.replace` | client | `internal/vault` | page payload, plus `step_up` and `passphrase` | `replace_key` |
| `keys.delete` | client | `internal/vault` | page payload, plus `step_up` | `delete_key` |

### Message types (settings)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `settings.theme.set` | client | `internal/settings` | `SettingsTheme` | `set_theme` |
| `settings.confirm_close.set` | client | `internal/settings` | `SettingsConfirmClose` | `set_confirm_session_close` |
| `settings.disconnect_action.set` | client | `internal/settings` | `SettingsDisconnectAction` | `set_disconnect_session_action` |

### Message types (files)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `files.list` | client | `internal/files` | `FilesList` → `FilesListing` | `list_directory` → `directory_listing` |
| `files.list.cancel` | client | `internal/files` | `FilesListCancel` → `Empty` | `cancel_directory_listing` (always succeeds) |
| `files.home` | client | `internal/files` | `FileRef` → `FilesPath` | `get_home_directory` → `home_directory` |
| `files.preview` | client | `internal/files` | `FilesPreview` → `FilesPreviewData` | `preview_file` → `preview_data` / `preview_error` |
| `files.preview.image` | client | `internal/files` | `FilesImage` → `FilesImageData` | `download_file_binary` with `for_preview` → `file_download_ready_binary` |
| `files.edit.open` | client | `internal/files` | `FilesEditOpen` → `FilesEditData` | `open_file_for_edit` → `edit_data` / `edit_error` |
| `files.edit.save` | client | `internal/files` | `FilesEditSave` → `FilesSaved` | `save_file` → `file_saved` |
| `files.mkdir` | client | `internal/files` | `FilesMkdir` → `FilesPath` | `create_directory` → `directory_created` |
| `files.create` | client | `internal/files` | `FilesCreate` → `FilesCreated` | `create_file` → `file_created` |
| `files.rename` | client | `internal/files` | `FilesRename` → `FilesRenamed` | `rename_file` → ack and `file_renamed` |
| `files.delete` | client | `internal/files` | `FilesDelete` → `FilesPath` | `delete_item` → `item_deleted` |
| `files.source.close` | client | `internal/files` | `FilesSourceClose` → `FilesSourceClosed` | `file_source_disconnect` → `file_source_disconnect_success` |
| `files.quick.open` | client | `internal/files/sftp` | `FilesQuickOpen` → `FilesQuickOpened` | `quick_connect` → `quick_connect_success` / `quick_connect_error` |
| `files.quick.cancel` | client | `internal/files/sftp` | `FilesQuickCancel` → `Empty` | `ssh_gateway_quick_cancel` (acknowledgement) |
| `files.quick.close` | client | `internal/files/sftp` | `FilesQuickClose` → `FilesQuickClosed` | `quick_disconnect` → `quick_disconnect_success` / `error` |
| `files.session.probe` | client | `internal/files/sftp` | `FilesSessionProbe` → `FilesSessionCapability` | `probe_session_sftp` → `session_sftp_capability` |
| `files.session.directory` | client | `internal/files/sftp` | `FilesSessionDirectoryRequest` → `FilesSessionDirectory` | `request_session_directory` (ack) |
| `files.local.list` | client | `internal/files/local` | `Empty` → `FilesLocalSources` | `list_local_sources` → `local_sources_list` |
| `files.local.open` | client | `internal/files/local` | `FilesLocalOpen` → `FilesLocalOpened` | `open_local_source` → `local_source_opened` / `local_source_error` |

### Message types (smb)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `smb.share.list` | client | `internal/files/smb` | `Empty` → `SMBShares` | `list_smb_shares` (`smb_shares_list`, `smb_share_error`) |
| `smb.share.save` | client | `internal/files/smb` | `SMBShareSave` → `SMBShareSaved` | `save_smb_share` (`smb_share_saved`, `smb_shares_list`, `smb_share_error`) |
| `smb.share.delete` | client | `internal/files/smb` | `SMBShareDelete` → `SMBShareDeleted` | `delete_smb_share` (`smb_share_deleted`, `smb_shares_list`, `smb_share_error`) |
| `smb.connect` | client | `internal/files/smb` | `SMBConnect` → `SMBConnected` | `smb_quick_connect` (`smb_quick_connect_success`, `smb_quick_connect_error`) |
| `smb.connect.cancel` | client | `internal/files/smb` | `SMBConnectCancel` → `Empty` | `smb_quick_connect_cancel` |

### Message types (transfer)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `transfer.prepare` | client | `internal/transfer` | `TransferPrepare` → `TransferPrepared` | `prepare_transfer` (ack) |
| `transfer.cancel` | client | `internal/transfer` | `TransferCancel` → `TransferCancelState` | `cancel_transfer` (ack) |
| `transfer.copy` | client | `internal/transfer` | `TransferCopy` → `TransferCopyStarted` | `transfer_server_to_server` (ack, `s2s_transfer_error`) |
| `transfer.progress` | server | `internal/transfer` | `TransferProgressEvent` | `transfer_progress`, `s2s_transfer_progress` |
| `transfer.finished` | server | `internal/transfer` | `TransferFinishedEvent` | `transfer_finished`, `s2s_transfer_complete`, `s2s_transfer_error` |

A failed transfer carries `reason` when its code alone does not say why
(`internal/transfer/contract.go`): a write reason of the destination,
`transfer_quota`, `length_required`, `case_collision` (a folder copy to a
case-insensitive destination holds names that differ only in case;
`CONFLICT`, nothing written) or `overlap` (a folder copy onto itself, into
its own subfolder or onto a folder that contains it; `invalid_request` on
one source, `TRANSFER_UNAVAILABLE` across two connections to the same
server or two local sources; nothing written).

### Message types (permissions)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `permissions.get` | client | `internal/automation` | `PermissionsGet` → permission state with `path`, `metadata_token` | `get_file_permissions` → `file_permissions` |
| `permissions.set` | client | `internal/automation` | `PermissionsSet` → permission state with `old_mode`, `path` | `set_file_permissions` → `file_permissions_changed` |
| `permissions.job.prepare` | client | `internal/automation` | `PermissionsJobPrepare` → job state | `prepare_file_permissions` → `file_permissions_job` |
| `permissions.job.get` | client | `internal/automation` | `PermissionsJob` → job state | `get_file_permissions_job` → `file_permissions_job` |
| `permissions.job.apply` | client | `internal/automation` | `PermissionsJob` → job state | `apply_file_permissions_job` → `file_permissions_job` |
| `permissions.job.cancel` | client | `internal/automation` | `PermissionsJob` → job state | `cancel_file_permissions_job` → `file_permissions_job` |

### Message types (commands)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `commands.list` | client | `internal/commands` | `CommandsList` → `Commands` | `list_commands` (`commands_list`) |
| `commands.add` | client | `internal/commands` | `CommandSave` → `CommandSaved` | `add_command` (`command_added`, `commands_list`) |
| `commands.update` | client | `internal/commands` | `CommandSave` → `CommandSaved` | `update_command` (`command_updated`, `commands_list`) |
| `commands.delete` | client | `internal/commands` | `CommandDelete` → `CommandDeleted` | `delete_command` (`command_deleted`, `commands_list`) |
| `commands.set.list` | client | `internal/commands` | `Empty` → `CommandSets` | `list_command_sets` (`command_sets_list`) |
| `commands.set.resolve` | client | `internal/commands` | `CommandSetResolve` → `CommandSetResolved` | `resolve_command_set_parameters` |
| `commands.set.save` | client | `internal/commands` | `CommandSetSave` → `CommandSetSaved` | `save_command_set` (`command_set_saved`, `command_sets_list`) |
| `commands.set.duplicate` | client | `internal/commands` | `CommandSetRef` → `CommandSetSaved` | `duplicate_command_set` (`command_set_saved`, `command_sets_list`) |
| `commands.set.delete` | client | `internal/commands` | `CommandSetRef` → `CommandSetDeleted` | `delete_command_set` (`command_set_deleted`, `command_sets_list`) |
| `commands.set.convert` | client | `internal/commands` | `CommandSetConvert` → `CommandSetConverted` | `convert_legacy_command_set` (`command_set_converted`, `command_sets_list`) |

### Message types (gateway)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `prompt.interactive` | server | `internal/ssh/gateway` | `PromptInteractive` | `ssh_gateway_challenge` (`challenge_id` = `prompt_id`) |
| `prompt.respond` | client | `internal/ssh/gateway` | `PromptRespond` | `ssh_gateway_answer` |
| `gateway.setup` | server | `internal/ssh/gateway` | `GatewaySetup` | `ssh_gateway_progress` |
| `gateway.output` | server | `internal/ssh/gateway` | `GatewayOutput` | `ssh_gateway_output` |
| `gateway.input` | client | `internal/ssh/gateway` | `GatewayInput` | `ssh_gateway_input` |
| `gateway.ack` | client | `internal/ssh/gateway` | `GatewayAck` | `ssh_gateway_ack` |

### Message types (insights, inventory, service map, herdr)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `insights.sample` | client | `internal/hostops` | `InsightsSample` → `InsightsResult` | `request_session_insights`, answered by the event `session_insights` |
| `inventory.sample` | client | `internal/hostops` | `InventorySample` → `InventoryResult` | `request_session_runtime_inventory`, answered by the event `session_runtime_inventory` |
| `servicemap.scan` | client | `internal/hostops` | `ServiceMapScan` → `ServiceMapResult` | `request_service_map` (acknowledgement) |
| `herdr.snapshot` | client | `internal/hostops` | `HerdrSnapshot` → `HerdrResult` | `request_herdr_snapshot` (acknowledgement) |

### Message types (discovery)

| Type | Direction | Owner | Payload | Page event |
|---|---|---|---|---|
| `hostops.discovery.platform` | server | `internal/hosts` | `DiscoveryPlatform` | `host_platform` |
| `hostops.discovery.maintenance` | server | `internal/hosts` | `DiscoveryMaintenance` | `host_maintenance` |

## Step-up

`internal/auth/stepup` is the one step-up service
([ADR 0011](../adr/0011-http-api-and-cli-surface.md)). Consumers declare

```go
type StepUp interface {
	Consume(ctx context.Context, p principal.Principal, action principal.Action, target, grant string) error
}
```

A grant is bound to user, session, action and target, valid for 300
seconds and consumed once. `STEP_UP_MAX_AGE_SECONDS` (60 to 900) is only the
window of the shortcut: a session that authenticated with MFA or a passkey
within it gets a grant without a new proof. Every failure is
`step_up_required`.

Own-account actions take the user id as their target when the request has
none and refuse any other. The account routes are under
`/api/account/step-up/…`, the administrator routes under `/api/step-up/…`.

### Step-up actions (account and keys)

| Action | Used by |
|---|---|
| `key.upload` | `internal/vault`, also for the key created by `hosts.key_setup.run` |
| `key.replace` | `internal/vault` |
| `key.delete` | `internal/vault` |
| `host_key.delete` | `internal/ssh/hostkey` |
| `totp.enroll` | `internal/auth/totp` |
| `totp.delete` | `internal/auth/totp` |
| `passkey.enroll` | `internal/auth/webauthn` |
| `passkey.delete` | `internal/auth/webauthn` |
| `mfa.enable` | `internal/auth` |
| `mfa.disable` | `internal/auth` |
| `recovery.rotate` | `internal/auth` |
| `security_feature.update` | `internal/operations` |
| `user.create` | `internal/accounts` |

### Step-up actions (administration and operation)

| Action | Used by |
|---|---|
| `user.manage` | `internal/accounts` (target `<user id>:<action>`) |
| `user.mfa_reset` | `internal/accounts` |
| `recovery.reset` | `internal/accounts` |
| `ldap.link` | `internal/auth/ldap` |
| `ldap.unlink` | `internal/auth/ldap` (target `<user id>:<identity id>`) |
| `oidc.link` | `internal/auth/oidc` |
| `oidc.unlink` | `internal/auth/oidc` (target `<user id>:<identity id>`) |
| `oidc.self_link` | `internal/auth/oidc` (own account) |
| `github.config` | `internal/auth/github` (target `global`) |
| `github.link` | `internal/auth/github` (own account) |
| `github.unlink` | `internal/auth/github` (own account) |
| `settings.update` | `internal/settings` (target `global`) |
| `audit.retention` | `internal/audit` (target `global`) |
| `backup.create` | `internal/backup` (target `new`) |
| `backup.cancel` | `internal/backup` |
| `backup.download` | `internal/backup` |
| `backup.upload` | `internal/backup` (target `upload`) |
| `backup.restore_prepare` | `internal/backup` |
| `backup.restore` | `internal/backup` |
| `operations.session.disconnect` | `internal/operations` (target: session reference) |
| `operations.connection.disconnect` | `internal/operations` (target: connection reference) |
| `operations.transfer.cancel` | `internal/operations` |
| `host_key.global_add` | `internal/ssh/hostkey` (target `global`) |
| `host_key.global_delete` | `internal/ssh/hostkey` |
| `server.operation` | `internal/hostops` (target: operation intent) |

### Step-up actions (saved passwords)

| Action | Used by |
|---|---|
| `credentials.vault` | `internal/vault` |

### Step-up actions (automation runs)

| Action | Used by |
|---|---|
| `automation.run` | `internal/automation` |

### Step-up actions (schedules)

| Action | Used by |
|---|---|
| `automation.schedule` | `internal/automation` |

### Step-up actions (shared hosts)

| Action | Used by |
|---|---|
| `host.share` | `internal/sharing` (target: host reference and recipient) |

## HTTP edge

`internal/httpapi` is in front of every route.

- Pipeline: client address, security headers, administrator gate (404
  while `ADMIN_PANEL_ENABLED` is false), per-request deadlines (none for
  `/ws`), session, access level, origin, body limit, CSRF, handler. The
  body of an unsafe request is read only after the session, the access
  level and the origin passed. Routes without a session take at most
  16 KiB, and buffered bodies in flight share a budget (64 MiB signed in,
  16 MiB anonymous).
- Capabilities register patterns relative to `APPLICATION_ROOT`. A pattern
  outside the route catalog is refused; a catalog route without a handler
  answers 501, so an unwired package stays closed.
- Access levels: public (a valid session is still put into the context;
  unsafe methods still need CSRF and same origin), user, repair (also a
  recovery session: factor repair, settings page, sign-out), admin,
  upgrade (`/ws` checks origin and session itself) and probe (`/health`,
  `/ready`, static files).
- An API request without a valid session gets `401
  authentication_required` and the session cookie is cleared; a page
  request is redirected to the sign-in. A recovery session on other APIs
  gets `403 recovery_required`. A failure of the session store is `503
  unavailable`, never anonymous access.
- An unknown path answers the mux's plain `404`. A GET or HEAD request
  that asks for `text/html` outside the API paths gets the not-found error
  page instead, with the same status.
- CSRF tokens are MACs bound to the browser binding cookie
  `<SESSION_COOKIE_NAME>_binding`; an unsafe request from another origin is
  refused with 403.
- Client address: forwarding headers count with `TRUSTED_PROXIES` (hop
  count) only when the direct peer is in `TRUSTED_PROXY_CIDRS`, and every
  address the hop count skips must be in the CIDRs too. Addresses are
  compared after `Unmap()`.

## Sessions and sign-in

`internal/session` issues and validates browser sessions. A token is 32
random bytes; only its MAC is stored. A session is bound to the account's
authentication generation and to the installation's revoke-all epoch, so a
password change or a revoke-all ends it. Every ended session is also
written to the revocation journal in the same transaction (see "Session
revocation").

`internal/auth` holds the registries of sign-in providers and second
factors. A provider fails with `auth_failed` for every wrong combination,
with the same timing per hash kind. A pending sign-in (password accepted,
second factor outstanding) is not a principal: it is bound to the browser
binding, lasts five minutes, and at most five exist per user. The sign-in
forms and the factor routes share one rate limiter; the realtime endpoint
has its own, so realtime traffic cannot use up the sign-in budget.

## Files

`internal/files` owns the workspace; `internal/files/sftp` and
`internal/files/smb` implement the `files.Backend` interface.

- A source id is `<kind>:<handle>` with kind `sftp-session` (the SFTP
  subsystem of a terminal session), `sftp-quick` or `smb-quick`. A source
  is bound to the user and the browser session that opened it; an id that
  does not resolve for the caller is `SOURCE_UNAVAILABLE`. A revocation
  closes every source of the session.
- Paths are absolute and clean; `..` segments, control characters and
  paths above 4096 bytes are refused. Mutations also refuse the root and
  a leading `//`. A new name (create, upload, a changed name in a rename,
  a copy target) must not contain a backslash; an existing item with one
  can be deleted, moved, renamed and saved, and folder operations walk
  through it. A copy to another source refuses such a name. SMB applies
  the Windows name rules.
- `Backend.Write` is the one write path: new files, uploads, editor saves
  and host-to-host copies install the content as one replacement
  (temporary file, then rename). A lost reply after the final rename is
  `SAVE_OUTCOME_UNKNOWN` or `OUTCOME_UNKNOWN`, never a guess.
- Reads follow links, so a linked file can be shown, edited and
  downloaded; rename, delete, chmod and create act on the link itself.
- The preview and the editor share one decoding rule: a NUL in the first
  1024 bytes is binary, otherwise strict UTF-8, otherwise Latin-1. An
  editor save names the revision it read (SHA-256 of the bytes); a
  different revision fails with `EDIT_CONFLICT`.
- Listings are paged (`REMOTE_LISTING_PAGE_SIZE`) from a snapshot bound to
  user, session, connection, source and path.
