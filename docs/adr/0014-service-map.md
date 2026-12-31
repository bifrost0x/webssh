# ADR 0014: Service map of a connected server

## Status

Accepted

## Date

2026-12-29

## Context

Someone looking for the reason a page is down reads web server files, container
lists and port lists by hand. The data is there and readable over the SSH
connection. A map of it is only useful if it can be trusted: one wrong line
sends the reader to the wrong container.

## Decision

**One fixed program, read-only, on request.** `internal/hostops/servicemap`
embeds a POSIX shell program that prints what it finds; everything else happens
in Go. It runs on a separate channel of a session the user has open, takes no
input from the page, uses no `sudo`, runs nothing inside a container and writes
nothing. Environment variables of containers are removed by the query itself.
The web servers are never asked to test or print their configuration, because
that opens log files and can resolve names. An administrator can turn it off
(policy `hosts.service_map` in `settings_app`), and each reading is audited. The
button on a saved host without a session connects through the same path as **Connect**,
with all its checks, and only then reads.

**A line needs one target.** Names and addresses are resolved from the network
the web server is in, not from the host's. Two candidates give no line and a
reason. Which of two competing entries wins is not computed. Entries from files
carry the file and line, entries from labels the label.

**What was not read is part of the answer.** Every source has a state. The page
never says that all is well, only that nothing was found in what was read. If
the containers changed between the start and the end of a reading, the result is
marked.

**Certificates come from the running web server**, over a `direct-tcpip`
channel to a listener the same reading found on that host. No other address is
dialled.

**A map is a moment, not a state.** Every press that opens it reads the server,
except within a minute of the last reading. Nothing is read by a timer, a
status or a returning connection. An open map shows its age and is marked when
it is old, when a reading failed or when the connection is gone.

The result is kept in the browser tab only. Names from the host reach the page
as text.

**The evaluation has a budget.** The files come from a server that may be
hostile, and a few lines can include each other into millions. All readers draw
on one budget of work and end with their caller. What is cut off becomes a
note.

**On by default** since 2026-12-31; it was off at first. A reading gives an
account nothing its terminal on the same host does not already give. A choice
an administrator stored before stays.

## Alternatives considered

- **An agent on the host.** More data and live updates, but software to
  install, update and trust on every server.
- **The Docker API over a forwarded socket.** It covers containers only and
  gives WebSSH a channel that can also write.
- **Drawing every likely connection,** such as an application and the database
  its variables name. It needs secrets to be read, and it guesses.
- **Asking the web server for its effective configuration.** More complete for
  nginx, but it has side effects and often needs root.

## Consequences

- Parsers for four kinds of web servers have to follow their formats. Unknown directives
  lead to a note, not to a line.
- The rights of the SSH user decide how much is visible.
- `tests/lab/servicemap` holds servers with known faults and one without; the
  recorded answers are the reference for the evaluation and the page.
