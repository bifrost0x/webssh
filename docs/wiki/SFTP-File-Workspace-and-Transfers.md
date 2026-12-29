# SFTP and SMB File Workspace and Transfers

The File Workspace uses SFTP over SSH and can optionally open temporary SMB
shares. SFTP can reuse active terminal sessions, open saved SSH hosts, or
create temporary SFTP-only connections.

## Transfer history

The transfer panel keeps active, cancelling and failed or unconfirmed jobs
ahead of finished history. Use **Show** to filter active work, failures or
finished transfers, and **Previous** / **Next** to browse pages of 20 entries.
Older entries remain reachable when new transfers arrive. Each row shows its
source and destination; browser uploads and downloads explicitly identify
**This browser**. Remote addresses are captured when the transfer is queued,
so switching or closing a source tab does not relabel an existing transfer.
Cancellation, failure details and supported recovery actions remain on each row.
This history belongs to the current page and is not a persistent transfer log.

## Sources and tabs

Files opens:

- a saved SSH host, through its open terminal session when there is one;
- an active SSH session;
- a new SFTP connection;
- an SMB share when the administrator enables SMB;
- a directory of the WebSSH server the administrator shared with you
  (**Local: <name>**, see [Local Directories](Local-Directories)).

![Files with the saved hosts and an SMB share in the list on the left and the files of the chosen host beside it](https://github.com/bifrost0x/webssh/blob/main/assets/files-hosts.png?raw=true)

On laptops and larger screens these places stand in the host list on the left,
with the groups of the Workspace. A click opens the files on the active side.
The list stays open beside one side of files. Once both sides are in use it
closes to give them its width; **Hosts** brings it back, and it closes again
after a choice, with `Escape` or with a click into the files. A list closed by
hand stays closed; Files and Workspaces remember that separately. On tablets
the host column does the same. On phones the chooser is a dialog, and the page
of a host has a **Files** button.

**Open Files** on a host in the Overview and in Hosts leads to the same place.

A saved host without an open session (Quick SFTP) connects like a terminal:
a saved key or password is used at once, a missing password is asked for in the
connection dialog, and further prompts such as a one-time code appear as for a
terminal. It uses the saved route, its jump host or its SOCKS5 proxy, and asks
to trust unknown host keys of both hops; see
[Jump hosts](Profiles-Jump-Hosts-and-Commands). The files of a Tailscale SSH
host open only through its terminal session.

Each side has independent source tabs and directory state. The workspace starts
with one file area and can switch to a side-by-side layout for remote-to-remote
work. A source already open on the opposite side is not silently duplicated.

Tabs, folders and the layout come back after the page is reloaded. The browser
tab keeps host, user name and folder for this, never a password, and signing
out removes them. A host with a saved key or password connects again by itself.

SMB is opt-in and remains disabled with `SMB_ENABLED=false`. Enabling it
requires a non-empty `SMB_ALLOWED_TARGETS` list containing exact server
hostnames or IP addresses. The server field is resolved and checked against
that allowlist before a connection is opened. Whatever `BLOCK_INTERNAL_SSH`
says, an SMB server is never reached on loopback, link-local (including cloud
metadata addresses), multicast, unspecified, reserved or other non-global
special addresses; if any address a name resolves to is refused, the whole
name is refused. Private networks and tailnet addresses stay reachable.
SMB always uses TCP 445 and
requires SMB 3.1.1, signing, encryption, and secure negotiation. The current
authentication mode is NTLM. Guest or null sessions, DFS, Kerberos,
administrative shares, reparse-point traversal, and automatic reconnect are
not supported.

The SMB dialog sends the password only for the requested temporary connection;
manually entered passwords are transient.
Optional saved passwords are encrypted separately; see
[Saved Passwords](Saved-Passwords). **Use saved password**, below the password
field, offers them. Saving the share keeps the chosen entry assigned to it, and
so does connecting a saved share with it; the share then opens with one click.
For a share that is not saved, the entry is approved for that connection only.
To remove the assignment, choose **Enter manually** and save. Users may save
non-secret, per-user share definitions containing a display name, host, share,
domain, and username. Closing a source's final tab closes the connection after
any dependent transfer finishes. An application restart also removes all active
SMB sources.

For Active Directory or TrueNAS, first try the DNS domain such as `example.com`
in the domain field with an account name such as `alice`. Alternatively, leave
the domain field empty and use a UPN such as `alice@example.com`. NetBIOS domain
names may not be accepted by every server.

After authentication, WebSSH performs a non-mutating access inspection at the
share root. It separately records whether listing, file creation, directory
creation, and child deletion are granted, denied, or unknown. The workspace
shows confirmed write access, confirmed root read-only access, or unknown root
write access. This is evidence for the root only: ACLs on nested directories
can be more or less restrictive, so every operation still handles a remote
denial explicitly.

Connection failures show a sanitized reason in the SMB dialog. Failures that
reach the server-side connection job also include a reference in the form
`SMB-A1B2C3D4E5F6`. The server log (`docker compose logs webssh`) carries
the same reference with the failed phase (target resolution, transport
negotiation, security requirements, session authentication, share access or
lifecycle), the cause type and, where available, the SMB NT status; the
browser never sees these details.

Browser TLS and SMB encryption protect different links. TLS covers the browser
to WebSSH, while SMB encryption covers WebSSH to the share. The WebSSH process
must handle the submitted credentials and file contents, so deploy it on a
trusted host and allowlist only trusted SMB servers. This is not end-to-end
encryption between the browser and the share.

## Embedded active-session browser

In the single-terminal layout, an embedded SFTP browser follows the active SSH
session. Its state is separate from the standalone File Workspace, so switching
terminal sessions does not overwrite independent workspace tabs.

WebSSH probes SFTP availability for the selected session before showing the
embedded browser. Manual dismissal is retained for that session, and changing
viewport size keeps the mounted browser state instead of opening another
connection. Disconnecting the selected SSH session removes only its embedded
source; independent File Workspace tabs remain intact.

## File operations

### Keyboard

In the file list `F2` renames, `F5` refreshes, `F6` transfers the selection to
the other side, `F7` creates a folder, `Delete` deletes, `Ctrl+A` selects all and
`Tab` changes the side. `F5` refreshes the file list in the Workspace as well.

### New files

Use **New file** in the pane toolbar, context menu, or mobile action sheet.
Enter a single filename in the displayed directory. Existing files, folders,
and links are never replaced by this action. SFTP creates the file with
permissions `0600`, whatever the server's umask; a server that cannot set them
refuses the action. SMB retains the server's normal inherited ACLs. Optionally open the
empty file in the editor after creation. A failed editor open does not delete
the created file.

### Unix permissions

Permissions are disabled by default. Enable **Settings → Administration →
Features → Change file permissions**. This is an instance-wide setting;
remote SSH permissions and safe SFTP server support are still required.

An explicitly supplied `SFTP_CHMOD_ENABLED=true` or `false` in Compose/environment
is authoritative and locks the Admin switch. The UI shows the variable and
explains how to remove or change it. Recreate the container after changing
Compose; restarting alone does not replace environment variables.

Existing Compose files remain supported. Their explicit value is preserved as
an initial Admin value if no saved value exists. Removing the environment override
reveals the saved value; inspect it in Settings before changing deployment policy.

The switch applies to open sources as well, within two seconds: after turning
it on, open or refresh a directory and the action becomes available; after
turning it off, further permission changes are refused. No reload or reconnect
is needed. No WebSSH administrator role is required for using the action;
the remote account must have permission to change the selected object's mode.
Disable it in Administration when there is no environment override, or set the
explicit environment value to false and recreate the service. Unavailable actions
remain disabled with an explanation; direct mutation requests are denied.

The action appears for SFTP sources after a successful handshake advertises
`lsetstat@openssh.com` version 1. SMB has no Unix permission editor. Unsupported
servers fail closed; WebSSH does not fall back to ordinary path-based chmod,
shell commands, or sudo.

The OpenSSH server of Windows keeps only a read-only attribute. Files show as
`0600`, or `0400` when read-only; only these two modes can be set. Any other
mode fails with "The server reported different permissions.", but Windows has
already set or cleared the read-only attribute by the owner write bit of that
mode: `0444` leaves the file at `0400`, `0644` at `0600`. Windows refuses to
replace a read-only file, so uploads and editor saves onto it fail until it is
set to `0600`.

Select one or more regular files and/or directories in one pane and choose
**Permissions** from its toolbar, context menu or mobile actions. Set separate
three-digit modes for **files** and **folders**, for example `644` and `755`.
Directory execute means traversal; file execute makes files executable. Removing
owner access requires an additional confirmation and can lock you out.

**Include folder contents** is optional and off initially. Without it, only the
selected objects change, as with command-line `chmod` without `-R`. With it,
WebSSH first inspects selected trees, counts files, folders and skipped symlinks,
and prepares a read-only preview. Review both modes and the counts before
explicitly applying. Files are processed before folders, with deeper folders
before their parents. There is no chown or ACL editor; special files and
setuid/setgid/sticky modes cannot be edited. Symlinks are never descended into.

A selection can hold any number of objects. At most two permission jobs run
per instance, one per user and source. A job is bounded
to 10,000 entries, a depth of 64 and a 4 MiB metadata/name budget. Preview
and application have 90-second and 300-second deadlines, including queue wait;
existing control-message byte/rate limits also apply. Oversized requests stop
during preview without changing permissions. A preview expires after
**120 seconds** and can be applied once. Its target paths and modes are held
server-side and cannot be changed by the confirmation request.

Before each write, WebSSH rechecks authorization, the source, observed ancestor
metadata and the planned object's metadata. It stops at the first detected
change, error, disconnect, cancellation or uncertain result. The dialog shows
progress and completed changes. Cancelling or closing stops remaining work;
an operation already in flight can still complete. This is not an atomic
transaction, and completed changes are not rolled back. Inspect the remote
state before creating a new preview after a conflict or unknown outcome.

The existing single-object API still uses signed metadata tokens with a
**60-second** lifetime. Background jobs retain their own bounded, immutable
preview rather than extending or bypassing those tokens.

A file is changed through an open handle whose attributes (type, mode, size,
modification time, owner) must still match what the preview saw, so a folder
replaced by a link just before the change cannot redirect it. Folders, and
files the account may not open, are changed by path with no-follow on the
final component right after a matching check; one server round trip remains
in which a concurrent ancestor rename is not detected. SFTPv3 has no inode
identity, so a replacement with identical attributes cannot be told apart.

Permission changes therefore run only below folders nobody else can rename:
every folder above a planned file or folder, inside the tree as well, must
not be writable by group or others unless it has the sticky bit (as `/tmp`),
and must belong to root or to the account WebSSH signed in as (the owner of
its login directory). Otherwise a background job stops at the scan, and a
single-object change before it is sent, with `UNSAFE_PATH`; nothing changes.
A server that reports no owner gets the same answer. Use
trusted servers and appropriately restricted remote accounts. Do not enable
this feature for privileged accounts working in directories that untrusted
users can replace or modify without suitable server-side isolation. Metadata
checks detect observed changes; they are not an atomic compare-and-set.
Unix rwx values do not describe every ACL rule. Changing mode can affect POSIX ACL
masks; hardlinks share the same inode and therefore the same permissions.

### Saving and uncertain results

The editor's **Review changes** step separates the target endpoint and path,
removed and added lines, and final save actions. Red `−` lines show removed
text; green `+` lines show added text, with their respective line numbers.
Large comparisons remain bounded and explicitly show when shortened; expand
the full original/edited versions before saving in that case. **Back to editing**
keeps the draft, **Download original** preserves the opened file's exact bytes,
and **Save reviewed changes** saves only the reviewed version.

SFTP editor saves stage content in a privately and exclusively created file,
retain ordinary rwx permissions, and require atomic replacement. Known special
bits or an owner/group mismatch prevent replacement. SFTP v3 does not provide
general ACL preservation: inode replacement can lose extended ACLs. Use another
method when exact ACL preservation is required. A file opened through a
symlink, such as `/etc/nginx/sites-enabled/site`, is saved by replacing the
link target; the link itself stays unchanged. If staging fails, a private
`.webssh-tmp-*` file may remain on the remote server; WebSSH avoids unsafe
path-based rollback when an object could have changed concurrently.

A lost mutation acknowledgement is shown as an unknown result. Refresh and
review the remote state before acting again. The editor keeps the draft and
blocks another save after an uncertain outcome; download the draft, explicitly
reopen the file, then compare. A matching delayed success can reconcile the
result. Successful creation or rename is not a promise of power-loss durability.

Supported operations include:

- directory listing and navigation;
- create directory;
- rename;
- move files or folders on the same source with the pane's **Move…** action and
  folder picker, or by dragging them onto a destination folder in the current
  File Workspace pane, the embedded active-session SFTP browser, or the other
  pane;
- delete;
- drag-and-drop file and folder upload;
- single and batch download;
- folder download as ZIP;
- server-to-server copy;
- image and syntax-highlighted text preview;
- log tail preview;
- inline text editing and save;
- selection and context-menu actions.

Large folders load in pages. The footer says when more entries are available
and has a **Load more** button. Sorting by name, size or date and **Select all**
cover only the entries loaded so far. Sorting uses the column headings of the
File Manager; the panel beside a terminal sorts by name. A folder lists at
most `MAX_TRANSFER_MEMBERS` entries: at that limit an error says so, the loaded
entries stay and **Load more** is no longer offered.

Deleting several items sends one request at a time and can be stopped. The
summary counts what was deleted, what failed, what was not confirmed and what
was not processed.

Characters that hide or reorder text in a name are shown as a code such as
`[U+202E]`, also in the audit log view. This only changes the display: every
request uses the real name.

All operations authenticate the WebSSH user, resolve the opaque source ID
server-side, verify source ownership, and enforce the named capability before
touching SFTP or SMB.

## Transfer architecture

![WebSSH realtime session and bulk transfer lifecycle showing transfer records, single-use tokens, HTTP streams, and bounded jobs](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/session-and-transfer-lifecycle.png?raw=true)

The control record retains user and connection ownership while the body path
uses a short-lived token. This separation keeps large payloads away from the
realtime channel without weakening cancellation, quota, or lifecycle
tracking.

Large file bodies do not travel as base64 realtime messages. The realtime channel creates
bounded control state and single-use user-bound transfer tokens. HTTP routes
stream upload, download, and folder archives.

The body routes are:

- `POST /api/transfers/<token>/upload` for streamed uploads;
- `GET /api/transfers/<token>/download` for streamed file downloads;
- `GET /api/transfers/<token>/folder-download` for bounded folder archives.

Downloads intentionally do not implement HTTP byte ranges. A request carrying
`Range` still receives the complete `200` response and `Accept-Ranges: none`.
The server opens the remote file once before creating the response, obtains the
security-relevant size from that same handle, and keeps that handle for the
whole stream. Renaming or replacing the pathname while a response is active
therefore cannot switch the stream to another object. A file that reports
size 0 but has content, such as `/proc/cpuinfo` on Linux, is read to its end
without a `Content-Length`, within `MAX_DOWNLOAD_SIZE`.

![Diagram: copying a file from one server to another through WebSSH, with replace, skip and cancel](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/server-copy.png?raw=true)

A server-to-server copy streams through WebSSH without passing your own connection; replace, skip and cancel never leave a partial file.

Server-to-server work runs as a bounded cancellable background job. The
transfer queue tracks progress, errors, cancellation, and conflict choices such
as skip or overwrite.

An SMB source uses one authenticated SMB session for navigation and transfers.
Cancellation is one idempotent request: the queue changes to **Cancelling** once and waits for
the authoritative terminal event instead of requiring repeated clicks.

HTTP responses, realtime events, notifications, and queue rows use
the same allowlisted transfer failure contract. The visible reason distinguishes
permission denial, an existing destination, a missing path, an unavailable
share or source, a timeout, a configured limit, cancellation, and unavailable
atomic replacement. Backend exception text, paths, and credentials are not
reflected to the browser.

When the browser or server knows the actual byte count, configured-limit
errors include the operation, actual size, and exact limit. Unknown or
untrusted sizes are never guessed.

Uploads and server-to-server copies start with a no-overwrite policy. If the
destination exists, the workspace asks whether to replace, skip, or cancel and
can apply that choice to the remaining batch. Replace uses a new authorized
transfer request and an atomic backend rename. If atomic replacement is not
available, the existing destination remains untouched and the queue explains
why the replacement was refused.

A new file receives the SFTP server's default permissions, as with any SFTP
client; servers that force a create mode (for example `internal-sftp -m`) are
supported. This holds for server-to-server copies too: the mode of the source
file is not carried over, so a private source (`0600`) can arrive
with the target's default (often `0644`). Copy private files only into
private folders, or give the target account a restrictive umask. A replacement keeps the previous file's mode. Its staged copy is
never more widely readable than the file it replaces; a server that cannot
guarantee this, a symbolic link, special permission bits or a different
owner or group prevent the replacement.

Queued and active transfers retain references to their source and destination
connections. Closing the last quick-connection tab defers disconnect until the
dependent transfer reaches a terminal state.

## Limits

| Variable | Default | Meaning |
|---|---:|---|
| `MAX_UPLOAD_SIZE` | 5 GiB | Maximum single file upload |
| `MAX_DOWNLOAD_SIZE` | 5 GiB | Maximum single file download |
| `MAX_ZIP_DOWNLOAD_SIZE` | 5 GiB | Maximum file content read for a folder archive or host-to-host copy |
| `MAX_TRANSFER_MEMBERS` | 10,000 | Maximum traversed entries |
| `MAX_PREVIEW_SIZE` | 512,000 bytes | Maximum preview content in memory |
| `MAX_PREVIEW_TAIL_LINES` | 10,000 | Maximum requested tail lines |
| `MAX_SUPPORTED_FILE_SIZE` | 1 GiB | Maximum remote file size accepted by preview service |
| `MAX_EDITOR_FILE_SIZE` | 5 MiB | Maximum inline-edited file size |
| `SFTP_OPERATION_TIMEOUT` | 30 seconds | Timeout per SFTP channel operation |

The limits are bytes (`5368709120` is 5 GiB); units such as `5G` are refused.
Before 3.5.2 they defaulted to 100 MiB and 500 MiB. Uploads stream to the
remote host, so raising `MAX_UPLOAD_SIZE` does not increase WebSSH memory use.
Each file is one HTTP request; a reverse proxy in front of WebSSH must allow
the same request body size (for nginx, `client_max_body_size`). There is no
overall time limit for one upload; it ends only when no data arrives for two
minutes. If an upload fails, see
[An upload fails](Health-Checks-and-Troubleshooting#an-upload-fails).

Default transfer quotas are 8 records globally and 2 per user. Background jobs
default to 4 globally and 1 per user. Uploads must send a `Content-Length` of at
most `MAX_UPLOAD_SIZE`; an upload without one is refused with `411` and the
reason `length_required` (before 3.5.2 it was reported as over the limit). `TRANSFER_TEMP_DIR` is no longer used; WebSSH accepts it
and logs that it has no effect.

## Folder downloads

WebSSH builds every folder archive itself, for SFTP and SMB alike, and writes
it to the response while it reads the files; no temporary file is created and
no remote `zip` command is run. Before the first byte is sent it walks the
folder: links are not followed, and a folder that contains a symbolic link
(on SMB a reparse point) or a special file (a named pipe, socket or device)
is refused; the message names the first such entry by its path inside the
folder. The member limit (`MAX_TRANSFER_MEMBERS`,
10,000), a depth of 50 and the declared total size refuse the download up
front as well. The bytes read stay within the smaller of `MAX_ZIP_DOWNLOAD_SIZE` and
`QUOTA_TEMP_BYTES_PER_USER`; the start-up log warns when `MAX_ZIP_DOWNLOAD_SIZE` is
not positive (every folder download is refused) or larger than that quota. A
limit that is only exceeded while streaming, for
example because a file grows, ends the download, and so does a file that is
shortened while it is read. Entries carry each file's modification time; a
backslash in a name becomes `_`. When that gives the name
of another entry in the same folder, a number is added before the extension
(`a_b (2).txt`), so extracting the archive overwrites nothing.

## Preview and editor safety

![File editor showing the destination, a coloured line diff, the original-file backup and the explicit save confirmation](https://github.com/bifrost0x/webssh/blob/main/assets/file-edit-review.png?raw=true)

Preview loads only bounded content. Tail mode limits requested line count. The
editor refuses files above its size cap and saves through the resolved, owned
file source.

Image previews and editor opens read the whole file. The memory they hold at
the same time is bounded across requests: 128 MiB for all users and 64 MiB per
user, both growing with `MAX_EDITOR_FILE_SIZE` so that one file of that size
always fits (above about 5 MiB, twelve times the limit per user and twice that
in total). A request beyond the bound waits for others to finish and, after
30 seconds, is refused with "Too many large files are being opened. Try again
shortly."

Preview, editor, download, archive, and server-to-server reads bind their byte
limits to the already-open remote object. SFTP obtains size and type through
handle `fstat`; SMB uses the SMB2 CREATE response and rejects directory or
reparse-point handles. Observed bytes remain capped as a second guard if a file
grows after it was opened. Path metadata is not reused to authorize bytes from
a later open.

For SFTP, the remote SSH account and server configuration define which paths
are reachable; WebSSH does not add a virtual allowed-folder boundary. Deploy
`internal-sftp` with a server-side chroot when a user must be confined to one
subtree. Handle binding prevents a later pathname swap, but it is not a
replacement for server-side filesystem confinement.

Text saves carry the revision that was previewed and reject stale content.
Atomic replacement is the default. If an SMB account cannot provide it, the
editor asks for explicit consent before using a recoverable swap that keeps a
backup until the new file is in place. A failed rollback leaves named temporary
and backup artifacts in the error so an operator can recover the content; the
dirty editor buffer remains open.

Saving keeps the file's line endings and encoding. A file that uses only CRLF
is written back as CRLF. In a file that mixes LF and CRLF, every unchanged line
keeps its own ending; new or changed lines take the ending of the line they
replace or follow. When the region between the first and the last change is
very large (over two million line pairs, for example 1,500 lines against
1,500), its lines are matched by position, which may move endings in that
region. A file with a carriage return that no line feed follows
(classic Mac line endings, progress output in a log) cannot be opened in the
editor, because the browser would turn every such character into a line feed;
preview and download it instead. Files that are not valid UTF-8 open as Latin-1 and are saved as
Latin-1. If the edited text contains a character Latin-1 cannot store, such
as `€` or an emoji, the save is refused and the draft stays open instead of
converting the whole file to UTF-8. The message names the first such character,
its code point and its line.

Treat remote content as untrusted. Previewing or editing a file does not make
its commands safe to execute.

## Server-to-server copy

Open source and destination in the two file areas, select items, and start the
copy. The server reads from one SFTP or SMB source and writes to the other
without routing the entire payload through the browser. The same bounded engine
covers SFTP-to-SFTP, SFTP-to-SMB, SMB-to-SFTP, and SMB-to-SMB copies.

Both connections remain owned by the same WebSSH user, both count against
capacity, and cancellation is tied to the server-owned transfer record.
Existing targets are not overwritten without the conflict decision described
above.

A folder is never copied onto itself, into its own subfolder or onto a folder
that contains it on the same source; two connections to the same server with
the same account count as one source. A folder copy to an SMB share is refused before anything is
written when two names in the folder differ only in upper and lower case,
because the share would store them as one, and when a name holds a character
SMB does not allow (`< > : " | ? *`, a trailing dot or space, or a device name
such as `CON`); the message names that entry. A folder that holds a named pipe,
socket or device is refused before anything is written, too; such an entry
cannot be read as a file.

Folder copies, folder downloads and recursive deletes on SFTP never follow
links. Each folder is checked again right before it is entered, and before a
file is read, written or deleted its folder must still resolve to the same
canonical path below the selected root. A folder replaced by a link while the
operation runs stops it with "The source changed during the operation" and
leaves the link target untouched. SFTPv3 addresses objects only by path, so
one server round trip between a check and the request it guards remains.
Paths longer than 4096 bytes inside such a tree stop the operation.

For two folders on the same source, the workspace offers **Move** instead of a
copy. It uses the source's rename operation, refuses root, self, descendant,
and existing-destination moves, and never replaces an existing item. SMB path
relationship checks are case-insensitive; renaming an item to a new upper and
lower case spelling of its own name in the same folder is allowed.

The **Move…** action is available in both the standalone File Workspace and the
embedded active-session SFTP browser. Its picker shows folders from the same
authorized source only and revalidates the original selection before sending
the correlated rename requests.

## Connection lifecycle

- Active terminal-backed sources follow the SSH session lifetime.
- Quick sources use the bounded temporary connection pool.
- Closing a tab releases a quick connection only when no remaining tab or
  queued/active transfer references it.
- A quick SFTP or SMB source that has not been used for five minutes is closed
  and its quota is freed; a running transfer keeps it open until it ends. The
  tab stays with its folder. The next folder opened there connects again with a
  saved key or password; otherwise **Reconnect** asks for the password.
- A browser reconnect (network change, VPN reconnect, a mobile tab in the
  background) keeps started uploads and downloads running. Transfers that have
  not started yet and server-to-server copies of the lost connection are
  cancelled.
- When the last tab of a user disconnects, quick SFTP and SMB sources are
  closed and their quota is freed. A reloaded page connects again.
  A source that a running upload or download still uses closes when that
  transfer ends. Signing out closes all sources immediately.
- A terminal session that ends leaves its file tabs with their folders.
  **Reconnect** opens them again, and so does a new session to the host.

## Troubleshooting

### Source list is empty

Open an SSH session, save a host, or choose **New SFTP connection**.

### Upload or download is rejected immediately

Check file-size, member, quota, rate, and token-expiry limits. Confirm the source
session is still connected.

### Transfer waits after closing a tab

This can be intentional. WebSSH retains the quick connection until queued or
active transfer references terminalize.

### Preview refuses a large file

Use a direct bounded download or tail mode. Preview and inline editing have
lower memory-oriented limits than raw transfer.

### A file name shows a replacement character

The name is not valid UTF-8, for example Latin-1 names from old archives or NAS
shares. The directory still lists, but WebSSH cannot open, rename, download or
copy that entry, and folder downloads, recursive deletes and copies that include
it stop with "Remote filename is not valid UTF-8". Rename it in the terminal,
for example with `convmv -f latin1 -t utf8 --notest <name>`.

### Server-to-server copy fails

Verify both sides are connected, writable, and owned by the same WebSSH user.
Check background-job and transfer quotas plus the target conflict policy.

## Sync the Workspace file browser with the terminal

In **Workspaces → Files**, **Synchronize folders with terminal** is enabled by
default in the compact header above the file list. Temporary probe failures
retry silently without adding status messages. This applies to the active
session's embedded browser, not the separate File Manager. In
**Settings → Preferences → Terminal**, each user can change
**Synchronize folders with terminal by default**. The preference is stored in
the user account and applies when opening or reloading the workspace. The
Workspace checkbox still overrides sync per SSH session for the current page;
switching sessions preserves those overrides.

Enabling sync first opens the terminal's actual working directory in Files.
Subsequent terminal navigation (`cd`, `pushd`, aliases, or a nested shell) is
observed from the remote process state. Opening a folder, using Up/Home, or
entering an absolute path in the embedded browser sends a quoted `cd -- '…'`
to that session. Selecting or previewing a file does not execute it. The browser
then follows the observed directory, including the result of a failed `cd` or
symlink resolution. Sync-generated input never uses broadcast mode.

The current implementation supports Linux targets with readable `/proc`,
`readlink`, and a `ps` implementation supporting `--ppid`, `pid`, `ppid`, `tty`,
`tpgid`, and `comm`. For WebSSH-managed tmux sessions it resolves the active pane
in the active window of that session. Ambiguous PTYs, inaccessible processes,
non-Linux targets, and restricted SSH exec channels report sync as unavailable.
No shell startup files are modified and no remote agent is installed.

Files-to-terminal navigation additionally requires an empty detected shell
prompt, bracketed paste mode, and a supported
foreground shell (bash, zsh, fish, sh, dash, or ksh). Shells without prompt-mode
signaling can still be followed, but automatic `cd` waits for a reliably
detected prompt. Finish any partial command or return from an application to
the prompt, then open the folder again. Navigation that cannot be sent safely
is **not queued for later execution**. When the terminal cannot follow, Files
opens the folder on its own, nothing is typed into the terminal, and a notice
says so once. Files stays in that folder until the terminal changes its own
folder; switching sync off and on, or to another session and back, returns to
the terminal folder.
For managed tmux sessions the outer terminal's alternate screen is expected;
the server separately rejects copy mode and alternate-screen applications
inside the active tmux pane. A confirmed directory change from a sync-generated
`cd` acknowledges that command even when tmux coalesces prompt-mode signals,
provided no user input or shell change occurred meanwhile. Unknown or replayed
prompts and unfinished manual input remain guarded.
For managed tmux, sending a folder change requires the explicit Bash primary-prompt
integration described in [Terminal and Persistent tmux Sessions](Terminal-and-Persistent-tmux-Sessions).
Directory following can work without it, but an Enter or Ctrl+C, terminal output,
or `bracket_paste_flag` alone does not authorize sending `cd`. The prompt marker
must match the current shell and generation, with an empty input state and
bracketed paste enabled. Other shells can still support directory following;
the explicit tmux prompt integration currently supports Bash only.
These are conservative UI guards, not an atomic shell protocol: custom prompt
behavior and concurrent input from another SSH/tmux client cannot be fully
inferred. Paths containing control characters are never sent to the terminal.

The directory is sampled about every 1.5 seconds while the opted-in Workspace
file panel is visible; folder clicks request a fresh sample. Hidden panels,
other application views, disconnected sessions, and disabled sync stop polling.
Unavailable targets retry with a longer delay. After identifier validation,
requests consume the per-user rate limit before the ownership lookup. Each
owned session allows one in-flight probe with bounded response size and a
timeout; probes use a separate SSH exec channel without interrupting PTY output.
There is no directory polling when sync is off.

### Creating folders and understanding directory permissions

**New Folder** opens a name dialog bound to the source and directory currently
shown, for both SFTP and SMB. Enter a single folder name, without slashes or
path components. Existing items are not replaced. Errors keep the entered
name; an unconfirmed outcome requires checking the directory before retrying.
**New file** retains its separate empty-file and optional editor workflow.

By default, changing a folder's Unix permissions changes that folder only.
Its contents keep their own permission bits, as with command-line `chmod`
without `-R`. Directory `x` means traversal (entering); removing `x` or write
access can still affect access through that directory. To change descendants
as well, explicitly enable **Include folder contents** and review the preview.
Use the separate file and folder modes to avoid making ordinary files executable
or removing directory traversal unintentionally. SMB Unix-permission editing
and additional remote privilege remain unsupported.

## Related pages

- [SSH Connections and Host Keys](SSH-Connections-and-Host-Keys)
- [Configuration Reference](Configuration-Reference)
- [Security Model and Hardening](Security-Model-and-Hardening)
