# Terminal and Persistent tmux Sessions

WebSSH uses xterm.js in the browser and SSH channels opened by the server. One
authenticated WebSocket per browser tab carries terminal control and output.

## Session workspace

The terminal supports:

- multiple session tabs;
- one-, two-, and four-pane layouts, or floating windows;
- broadcast input to explicitly selected sessions;
- a command palette, terminal search and other
  [keyboard shortcuts](#keyboard-shortcuts);
- configurable scrollback from 50 to 10,000 lines;
- transcript download;
- recent connections;
- persistent session names;
- a global notepad and notes for each saved host (in the session's context
  area); the notepad saves as you type, and when another page saved it in
  the meantime it keeps your text and reports a conflict instead of
  overwriting (copy your changes before choosing **Discard draft and
  reload**);
- manual reconnect.

A pane without a session asks where to connect. The field finds saved hosts by
name, address, user or group; `user@host` or `user@host:port` opens Quick
Connect with that target filled in, unless a saved host already matches. Below
it are tmux sessions you detached in this tab, the hosts this browser connected
to last (favorites until there are any) and the remaining hosts. A lock marks a
host that asks for its password.

The terminal shows text only, no images (sixel or inline images). WebSSH
therefore reports the pixel size of the terminal as unknown, so programs such as
`fastfetch` print a text logo instead of an image that would leave empty lines.

On macOS, use the platform's Command equivalents for copy and paste.

`Ctrl+C` copies selected text. With no selection, it sends the normal interrupt
character to the remote process.

Text you select with the mouse is copied as soon as you release the button. To
turn this off, use **Settings > Preferences > Terminal > Copy selected terminal
text**. The setting is stored in this browser; `Ctrl+C` keeps working as
described above.
While a program such as tmux, Vim or Herdr uses the mouse itself, hold `Shift`
(Option on a Mac) to select text.

A right click pastes the clipboard. The browser may ask once whether WebSSH may
read it. If you block that in Chrome, Edge or another Chromium browser, the
right click opens the browser menu again; its Paste entry still works.
To turn this off, use **Paste with the right mouse button** in the same
place. `Shift` and a right click open the browser menu. While a program uses
the mouse itself, which includes persistent tmux sessions, a plain right click
goes to that program, and `Shift` (Option on a Mac) and a right click paste.
Firefox always opens its own menu with `Shift`, and may ask you to confirm each paste. The browser
allows WebSSH to read the clipboard only over HTTPS or on `localhost`; elsewhere
the right click keeps opening the browser menu.

### Keyboard shortcuts

While you type in a terminal, all keys go to the remote program, including
`Ctrl+K`, `Ctrl+F`, `F1`, `Tab` and `Esc`. WebSSH keeps only copy, paste and three
shortcuts for itself:

| Keys | Action |
|---|---|
| `Ctrl+Shift+K` | Open the command palette: hosts, sessions, commands and actions |
| `Ctrl+Shift+F` | Search in the terminal (also the search button in the tab row) |
| `Ctrl+Shift+F6` | Move the keyboard focus to the active session tab |

On a session tab the arrow keys select a tab, `Enter` opens it, `F2` renames it,
`F5` reconnects, `Delete` closes it, and `Tab` moves on to the rest of the page.
When you close the tab shown in a single pane, the tab beside it takes over.

When a connection has ended and the terminal has the focus, `R` retries it and
`Enter` closes the tab, like the buttons below the output. Both work one second
after the end, so that a line you were still typing does not close the tab.
After `Enter` the focus is on the next tab, not in its terminal, so nothing you
still type reaches another host; `Enter` again opens it.

Outside terminals `Ctrl+K` opens the command palette, also from a search field;
text areas and dialogs keep the key. Outside terminals and text fields `Ctrl+F`
opens the terminal search, `F1` the command library and `Ctrl+/` the list of all
shortcuts, and `Ctrl+1` to `Ctrl+9` switch tabs. Some browsers keep `Ctrl+Tab` and `Ctrl+Shift+N` for themselves.

### Screen readers

Terminal output is hidden from screen readers by default, because exposing it
slows down large output. Turn on **Terminal appearance > Screen reader support**
to have it read out. The setting is stored in this browser and applies to open
terminals at once. It is not available on Android.

### Phones and tablets

The bar above the terminal names the host and the state of the connection. Tap
the name for all open sessions. The buttons beside it open the files and the
commands of the session; the menu holds the diagnostics, the notes, the search,
the broadcast, the transcript, the presets and the terminal appearance, on
tablets also the split layouts. A sideways swipe over the terminal switches to
the next session.

On a phone the session tools open as a sheet. Pull its handle up for the full
height or down to close it.

The keyboard button below the terminal opens the command field. On touch screens
the keys that phone keyboards lack are beside it:

- Esc, Tab and the arrow keys go straight to the terminal. Tab first sends the
  text in the command field, without Enter, so the shell can complete it. Hold an
  arrow key to repeat it.
- Ctrl applies to the next character you type: tap Ctrl, then `c`, to interrupt
  a program.
- `/`, `|`, `-` and `~` are typed into the terminal, or combined with Ctrl.
- Copy copies the terminal selection; double-tap a word to select it. Paste
  inserts the clipboard.

**Settings → Preferences → Terminal keys on touch screens** selects the keys. Home,
End, Page up, Page down, Delete and F1 to F12 are off by default. The choice is
saved in this browser, so a phone and a tablet can differ.

### Scrolling in persistent tmux sessions

When starting or reattaching a persistent session, WebSSH enables tmux's `mouse`
option for that exact session. With tmux's standard bindings, scrolling up enters
copy mode and reads the remote history; scrolling down returns towards the live
screen. Press `q` to leave copy mode. Mouse-aware applications keep receiving
their own mouse input. Custom tmux mouse bindings remain authoritative.

This changes no global or server options, `.tmux.conf`, history limits, or
clipboard policy. Reattaching preserves the existing shell process and history;
other clients attached to the same tmux session share its session-local mouse
setting. Other sessions are unchanged. Existing connections receive this setting
on their next connection or reattachment. To activate it immediately from the
current tmux session without disconnecting, run `tmux set-option mouse on`.

tmux handles ordinary mouse selection in that session. Hold Shift
(Option on a Mac) while dragging to use the browser terminal's selection instead. The remote tmux history
is separate from WebSSH's configurable local scrollback; its scrollbar does not
represent tmux's remote history. The remote tmux must support the session-local
`mouse` option.

When tmux mouse mode owns the selection, WebSSH accepts tmux's bounded OSC 52
clipboard request for that persistent session. A visible WebSSH notification
requires a fresh **Copy** click before the remote text reaches the browser
clipboard. Replayed output and ordinary non-tmux SSH sessions cannot request a
clipboard write. Browser clipboard permissions still apply. When the text is
longer than the preview in the notification, the notification also shows how
many characters and lines it holds.

Remote OSC 52 clipboard requests are limited to 128 KiB of decoded UTF-8 text.
Oversized OSC/DCS control strings are discarded by the terminal parser before
they can accumulate unbounded browser memory.

### Remote tmux clipboard configuration

WebSSH preserves the remote tmux clipboard configuration on both new connections and
reconnects. It does not change `set-clipboard` or `allow-passthrough` automatically.
Existing persistent sessions keep using the same tmux server and session names.

For tmux's own copy mode, `set-clipboard external` allows tmux to send clipboard
requests when the attached terminal supports them, while preventing applications
inside tmux from setting its clipboard buffers. Applications such as editors that
emit their own OSC 52 sequences may need additional operator configuration.

`set-clipboard` is a **server-wide** option, even when a command includes
`-t session`. If you deliberately want applications in every session on that
server to set clipboard contents, configure this on the remote host:

```tmux
set-option -s set-clipboard on
```

This also affects other sessions and attached native terminals using that tmux
server. WebSSH's Copy confirmation protects only the WebSSH browser, not those
other clients. Leave the existing policy unchanged if that broader effect is
unwanted.

`allow-passthrough` is needed only for applications using tmux's DCS passthrough
wrapper, not for ordinary tmux copy mode. On tmux versions supporting the option,
an operator who wants it across windows can explicitly configure:

```tmux
set-option -gw allow-passthrough on
```

This changes the default for existing and future windows on the server that
inherit it. Explicit window or pane overrides still take precedence; inspect and
configure those individually if needed. Using only `-t session` changes the
selected window, not all windows of that session. Passthrough also permits other
wrapped terminal sequences, so enable it only where intended.

These settings belong in the remote account's tmux configuration, or can be
applied to a running server without killing sessions. See the
[tmux clipboard guide](https://github.com/tmux/tmux/wiki/Clipboard) for terminal
capability checks and application-specific setup.

## Broadcast input

Broadcast mode sends the same input to explicitly selected connected SSH
sessions. Opening broadcast shows a recipient picker with each `user@host:port`
and session identifier, so sessions with identical names remain distinguishable.
The selection stays fixed: new sessions are not added automatically. A removed,
disconnected or reconnected recipient blocks sending until you choose the
recipients again. Use **Recipients** to review or change the selection.

The compact command field preserves pasted line breaks; pasting or editing does
not send anything. Press **Shift+Enter** to add a line, or **Enter** / **Send to
selected** to submit. Multiline or control-character input opens the same safety
preview used by terminal paste, listing every selected recipient. Confirmation
is bound to that complete selection; changing it or reconnecting a recipient
cancels the pending send. Cancel keeps the draft. Broadcast appends Enter when
sending, including after removal of trailing line breaks in the preview.

One mistake in a broadcast reaches every selected server:

- verify the visible target set;
- start with a harmless command;
- avoid interactive programs with divergent state;
- disable broadcast immediately after the intended action.

WebSSH does not interpret whether a command is safe for every target.
The command is retained if a recipient rejects input. A partial-send warning
means some sessions may already have executed it; inspect those sessions before
retrying.

## Review pasted terminal input

Pasting a safe single line into a terminal remains immediate. Text containing
line breaks or control characters opens a preview showing the exact destination
and visible markers such as `[LF]`, `[CR]`, `[TAB]` and `[ESC]`. You can remove
trailing line breaks before confirming. This is an input review, not a judgment
that the command is safe.

The review covers browser and context-menu paste, paste with the right mouse
button, the command palette's **Paste Clipboard** action, and the mobile command input. Pasting such text into
the mobile command field opens the same review before the browser can strip line
breaks; confirmation pastes directly into the displayed terminal. Cancel sends
nothing. Switching sessions, closing a session or losing its connection cancels
the pending review, including an outstanding clipboard read. Reconnect and
switching back do not reuse the earlier approval.

Confirmed terminal paste retains xterm's bracketed-paste behavior when the
remote application enables it. A terminal without bracketed-paste support may
execute each pasted line immediately. Input continues through the existing
UTF-8 chunking and backpressure handling.

## Focused session workspace

The single-pane layout can place the active session's SFTP browser beside the
terminal and show Linux resource information alongside notes. On wide desktop
layouts, the SFTP companion can open for a single connected session; manual
dismissal is respected for that session.

The context area follows the selected session and keeps Notes, Commands, Files,
and supported diagnostics within reach. WebSSH probes each capability instead
of assuming that every SSH target is Linux or provides SFTP. Unsupported tools
stay unavailable while the core terminal remains usable. Switching sessions
or resizing the browser preserves the current context without reconnecting SSH.

### Commands for the active session

The Commands context searches the user's Commands and Command Sets, filters
entries by the detected operating system where applicable, and inserts one
reviewable line into the active terminal. It does not press Enter. The optional
`sudo` control prefixes the inserted command; WebSSH never stores or answers a
sudo password, so any required prompt remains visible in the terminal.

## Diagnostics

For supported Linux targets, WebSSH can request:

- CPU, memory, disk, load, and uptime;
- process and network-throughput counts;
- history and pressure charts;
- top CPU and memory processes;
- systemd service inventory;
- Docker container inventory.

Service action controls do not execute commands. They generate an allowlisted
`systemctl` command and copy it to the clipboard with visible confirmation. The
operator decides whether and where to run it.

Diagnostics read from the current SSH session. They do not replace host
monitoring and give no additional privileges.

## Browser refresh and reconnect

![WebSSH realtime SSH session and bulk transfer paths with ownership and transport boundaries](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/session-and-transfer-lifecycle.png?raw=true)

Terminal control and output use authenticated WebSocket messages around an
owned, process-local SSH session. Bulk transfer bodies take the separate bounded HTTP
path shown below; they are not encoded into terminal events.

Each live output event is charged to per-browser, per-user, and process-wide
budgets until the browser acknowledges accepting it. At capacity, WebSSH stops
reading the SSH channel so SSH/TCP backpressure applies. A browser that
keeps an acknowledgement budget blocked for the configured timeout is
disconnected, while its underlying SSH or persistent tmux session stays
available for reconnect.

The browser can restore UI state for live sessions after refresh without
injecting terminal input. The underlying SSH transport remains process-local;
a WebSSH process restart closes a normal SSH session.

When a network stops delivering without closing the connection, a visible
page notices it within about 20 seconds of typing, or about 40 seconds when
idle, and reconnects. WebSSH ends the page's old connection first, so input
that was still on its way there is dropped and cannot run later. The page then
asks you to check what you typed last. Other tabs and browsers stay connected.

Manual reconnect behavior depends on authentication:

- stored-key and Tailscale sessions can reconnect directly when authorized;
- a session of a saved host connects directly with the password assigned to
  that host, as long as the host still has the same address, user and route;
- other password sessions reopen a pre-filled connection form at the password
  field;
- a session whose key was deleted or cannot be used, or whose saved jump host
  is gone, opens the pre-filled form as well.

A live session stays open while the form is shown, and the session the form
opens keeps the tab's name. Reconnecting a persistent tmux session never ends
tmux: the new connection resumes it. If you change the address or user in the
form, the session is resumed only where the new address has it, for example the
same machine under a new IP address. Otherwise, or if the new connection runs
without tmux, the old session waits under **Continue working**.

Passwords are not retained in the session object for reconnect.

The output of an ended session stays readable: you can scroll, select and copy
it above the bar with **Retry** and **Close tab**. **Retry** follows the same
rules: sessions with a key, Tailscale or a password assigned to the saved host
connect at once, other password sessions open the form.

## Startup commands

A saved host or a Quick Connect can run something once the connection is
made: free text, a command from the library with its parameters, or a command
set. The server checks it (at most 4096 characters, no NUL; line breaks become
Enter) and sends it as the first input of the session. A command or set is
read from the user's own library at that moment. A startup command never runs
when a persistent tmux session is reattached. A parameterized command set
asks for its values after connecting.

## Persistent tmux sessions

![Diagram: a terminal that keeps running when the laptop closes and continues on a phone, with and without tmux](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/carry-on.png?raw=true)

What happens to a running terminal when the laptop closes and the session continues on a phone, with and without tmux.

tmux runs on the remote SSH host. It keeps the remote shell and commands alive
when the browser closes, the WebSSH transport disconnects, WebSSH restarts, or
the user signs out. A password change, locking or deleting the account ends the
tmux sessions of connected terminals. A detached tmux session has no WebSSH
connection to end it through; WebSSH lists it in the security audit log as
`TMUX_SESSION_NOT_ENDED` with host, port, SSH user and session name
(`reason=detached`). The same entry with `reason=kill_unconfirmed` means the
connection was open, but the host did not confirm that the session ended, for
example because the connection had already dropped; it is also written when the
user closes a tab with **End tmux**. End it on that host with
`tmux kill-session -t <name>`.

### Closing a tmux tab

Closing the tab of a connected tmux session asks what to do with tmux:

- **Detach (keeps running)** closes the tab and leaves tmux running on the
  host. The session waits under **Continue working** on the Overview and in an
  empty pane (with the classic Overview only there), also when the page loses
  its connection to WebSSH in between, and after a reload as a reconnect tab.
  Reconnecting attaches the same tmux session.
- **End tmux** closes the tab and ends the tmux session on the host, as earlier
  releases always did.

**Remember my choice** stores the answer for the account. **Settings → When
closing a tmux tab** changes it again or returns to asking each time. A
remembered choice still follows **Ask before closing a session**. Tabs without
tmux close as before.

If the connection has already dropped, WebSSH cannot end tmux, so closing the
tab, also with **Close tab** or Enter, asks a different question: **Close and
keep** leaves the session under **Continue working** and, after a reload, as a
reconnect tab; **Remove from WebSSH** drops it like a reconnect tab. A
remembered **Detach** keeps the session without asking; a remembered **End
tmux** cannot be carried out and asks. If tmux ended with the terminal, for
example after `exit`, or runs in another tab again, the tab just closes; a host
that takes longer than two seconds to confirm that leads to the question.

**Remove from WebSSH** on a reconnect tab, or closing that tab, removes the
session from WebSSH for good, for example after its tmux session or the access
to the host is gone. WebSSH has no connection to the host at that moment and
does not end tmux. If it still runs, end it on the host with
`tmux kill-session -t <name>`; the message after closing and the security audit
log (`TMUX_SESSION_NOT_ENDED`, `reason=forgotten`) name it. The **×** beside a
session under **Continue working**, on the Overview and in an empty pane, does
the same after a question.

If the tmux session no longer exists on the host when you resume it, for
example after a reboot, tmux starts an empty one, and WebSSH says so. Startup
commands do not run in it if WebSSH still had the session on record.

When the host refuses the sign-in of a reconnect, for example because the key
expired or was removed there, the tab stays and says so. The next **Reconnect**
opens the connection form to choose another key or password, or to try the same
one again; the tmux session is resumed with it. The form also opens, with the reason, when the saved SSH key
was deleted or cannot be read.

Configuration:

```bash
TMUX_ENABLED=true
TMUX_DEFAULT=false
TMUX_SESSION_PREFIX=webssh
```

tmux is available by default but not preselected. Users opt in per
connection or saved host. `TMUX_DEFAULT=true` preselects it for new
connections; saved host preferences remain unchanged. An explicit value for
`TMUX_ENABLED` or `TMUX_DEFAULT` locks the matching Admin switch.

### Requirements

- tmux installed on the remote host;
- permission for the remote SSH user to create sessions;
- a usable shell environment;
- a stable prefix and remote username.

If tmux is unavailable, WebSSH falls back to a regular shell.

### Session identity

WebSSH creates or reattaches a remote tmux session using its configured prefix
and connection identity. New names consist of `[A-Za-z0-9_]` and are at most 190
characters, so every name WebSSH creates can be reattached. A reattach without
a display name keeps the stored one. Gateway sessions keep the gateway digest in
the name; Tailscale SSH starts tmux with UTF-8.

Disconnecting the WebSSH transport is different from killing the remote tmux
session. Use the deliberate kill action only when the remote workload should
end.

## Herdr sessions

With the optional Herdr integration enabled, a saved host can open the
[Herdr](https://github.com/herdrdev/herdr) client as its terminal session
instead of a standard shell or a persistent tmux session. A host uses either
tmux or Herdr, never both, and tmux behavior is unchanged. Herdr sessions are
not persistent WebSSH sessions: WebSSH keeps no session name, never stops Herdr
on the remote host and does not reconnect by itself; a manual reconnect attaches
to Herdr again. If Herdr is not installed, WebSSH falls back to a regular
shell. Folder synchronization and remote OSC 52 clipboard requests are
unavailable in a Herdr session. See the
[Herdr integration guide](Herdr-Integration)
for activation, the read-only Agents panel and the security boundaries.

## Idle timeout

`SESSION_TIMEOUT` defaults to 1800 seconds and closes idle WebSSH SSH sessions.
This does not imply a 30-minute browser HTTP-session timeout. A remote tmux
session can survive and be reattached later. Terminals without an attached
browser have a limit of their own, described under [Capacity](#capacity).

## Capacity

Default SSH quota is 10 sessions globally and 5 per user
(`QUOTA_SSH_SESSION_GLOBAL`, `QUOTA_SSH_SESSION_PER_USER`). Two accounts with
five sessions each lock everyone else out; raise the limits for more users.
A full quota answers "Maximum number of sessions reached.".

`SESSION_TIMEOUT` only ends sessions without input and output, so a terminal
whose remote program keeps printing never becomes idle. A terminal without an
attached browser therefore ends after `SESSION_DETACHED_TIMEOUT_SECONDS`
(default 86400, one day), whatever it prints, and frees its quota slot. The
time counts from the moment the last browser tab detached from the terminal, or
from its start if no tab ever attached; reattaching starts it again, output
does not. A tab that loses the connection or falls behind on output also
detaches. `0` turns the limit off.

- With tmux only WebSSH's SSH connection ends. The tmux session keeps running
  on the host and is offered for reattach as after an idle timeout.
- Without tmux the shell ends, together with the program running in it.

The browser shows no message for this, because no tab is attached at that
moment. The server log and the audit log record the end as
`SSH_SESSION_DETACHED_TIMEOUT` with `reason=detached_timeout`, the host, port,
SSH user and, with tmux, the session name. Before 3.4.1 such a terminal stayed
open until its owner signed out or closed it.

## Troubleshooting

### Terminal opens but stays blank

Check remote shell startup, banner or MFA interaction, channel logs, and the
browser's WebSocket connection to `<APPLICATION_ROOT>/ws`.

### Terminal disconnects behind a proxy

Verify WebSocket upgrade forwarding, proxy timeouts, CORS origin, and subfolder
prefix handling.

### Persistent session was not restored

Confirm tmux exists for the same remote user, the prefix did not change, and
the operator did not kill the tmux session. A regular shell cannot survive a
WebSSH restart.

### Diagnostics are empty

The remote system may not be Linux, commands may be missing, or the SSH user may
lack permission to inspect the requested data. Core terminal access remains
independent.

## Folder synchronization in an existing tmux shell

The **Synchronize folders with terminal** checkbox controls folder synchronization. Following the terminal in Files works without shell integration; sending a directory change into tmux requires Bash prompt detection.

1. Enable the checkbox and open **Set up Bash prompt detection** beneath it.
2. Copy the activation block. Finish or cancel any pending command, then paste and execute the complete block yourself at an empty Bash prompt in the intended pane. WebSSH never sends the setup block automatically.
3. Wait until WebSSH detects the helper, then press Enter at the empty prompt. The status changes to **Folder sync ready**.

The helper supports Bash 4.4 or newer with prompt expansion enabled and compatible tmux format arithmetic (tested with Bash 5.2 and tmux 3.4). It appends invisible hooks to the current shell's PS0, PS1 and PS2, preserving the original strings and leaving PROMPT_COMMAND unchanged. It writes only private options on that pane. It does not edit startup files, enable passthrough, restart shells, or change global/window options. Protected/exported prompt variables and repeated activation are rejected without replacing the prompt hooks.

Turning the checkbox off stops synchronization at once. The helper remains in that shell until it exits, including across tmux detach/reattach. Reconnection requires a fresh empty Enter after detection; transcript output cannot unlock synchronization. Other shells remain usable, but automatic Files-to-terminal navigation is unavailable without this integration.

Open quotes, continuations, here-documents, running commands, copy mode and unfinished input keep the terminal where it is; Files then opens the folder on its own. After input consumed by an interactive program (for example a normally completed `read`), multiline paste, or uncertain prompt counts, synchronization may remain paused. Finish or cancel the input, switch the checkbox off and on, wait for detection, and press Enter at the empty prompt. This conservative recovery avoids inserting commands into unfinished input. Prompt frameworks that later replace the hook-bearing prompt variables can also leave synchronization paused; WebSSH does not overwrite their configuration.

## Named workspace presets

Open **Layout → Workspace presets** in the workspace toolbar, or **Workspace presets** in the session menu on phones and tablets. Save a name, a layout of one, two or four panes and up to that many of your saved hosts. Presets belong to your account and store only the layout and references to hosts, never passwords, commands or terminal output.

Saved presets also appear by name directly in **Layout**; select one to apply its pane layout. The menu refreshes when opened and reflects saved or removed presets immediately. Applying a preset does not log in anywhere or run commands. The preset manager then shows a **Connect** button for each host, so you decide what to connect.

Existing assigned sessions remain connected. A smaller layout moves occupied panes together and keeps enough panes for every assigned session. More than four open floating windows must be docked or reduced before applying a preset. Deleted hosts are shown as unavailable in the manager; remove the affected preset and save updated choices.

Reconnection never proves that a previous command succeeded; inspect the remote state before repeating work.

## Related pages

- [SFTP File Workspace and Transfers](SFTP-File-Workspace-and-Transfers)
- [Profiles, Jump Hosts and Commands](Profiles-Jump-Hosts-and-Commands)
- [Architecture and Runtime Lifecycle](Architecture-and-Runtime-Lifecycle)
