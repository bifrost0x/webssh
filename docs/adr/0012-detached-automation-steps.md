# ADR 0012: Detached automation steps, parallel hosts, the host that runs WebSSH

## Status

Accepted

## Date

2026-11-29

## Context

Up to 3.4.2 a step was the exec request of an SSH session: the command
lived as long as the channel. A run of `apt upgrade` on four hosts showed
the cost. On the host that runs WebSSH in Docker, the upgrade of docker-ce
restarted the Docker service and so WebSSH. The shutdown cancelled the
step and closed the session, which ended apt in the middle of dpkg; the
host stayed half upgraded, the other hosts were skipped, and the run said
"Unknown outcome" and "Cancellation was requested". The hosts also ran one
after the other.

## Decision

**A step is a job on the host.** The engine probes each host once per run
and starts every step through a fixed launcher (`internal/ssh/remotecmd`,
`job/*.sh`) that hands the command to a runner outside the SSH session:

- a sudo step becomes a transient system unit (`sudo -n` starts
  `systemd-run`) where systemd runs;
- a step without sudo becomes a unit of the account's user manager when
  the account lingers, since without lingering the user manager and its
  units end with the last session;
- otherwise the runner starts with `setsid`, in its own session;
- with neither (no Linux `/proc`, no `setsid`, `mkfifo` or `head -c`, no
  writable home), the step runs in the SSH session as before and the
  record says `"execution": "attached"`.

The runner writes the step's output (at most 128 KiB per stream, the rest
drained), its exit status and the mechanism into
`~/.local/state/webssh-jobs/webssh-job-<run>-t<host>-s<step>-<random>`
(mode 0700). It enforces the step's time limit itself, SIGTERM then
SIGKILL after ten seconds, so a step ends even when WebSSH is gone. After
the time limit or a stop, the runner writes the exit status only once the
step's process group is gone, killing what is left after the grace. The
result is stored in the run record before the job's directory and row are
removed. A duration in the record is capped at the history's limit of
1801 seconds, also for a step collected long after its start. The
engine collects with long polls (ten seconds each), reconnects after a lost
connection with growing pauses, and removes the directory after the outcome
is in the run record. Before the start reaches the host, the engine writes
a row to `automation_jobs`; a restart of WebSSH therefore knows every job
it may have started. `Reconcile` runs after the start and every two
minutes: it signs in to the saved host (same address, port and user as the
run, current saved password still assigned, automation enabled), waits a
bounded time, writes the outcome into the run record with `"recovered":
true`, recomputes the host's and the run's outcome, and removes the job.
After 24 hours it gives up and removes the job's directory when it can
still sign in. A collected step ends the host's part of the run: its later
steps and the hosts not started yet are skipped.

**Cancel and shutdown differ.** A stop by the user, a revoked sign-in, a
grant that no longer holds and the run deadline end the job (SIGTERM to its
process group, SIGKILL after the grace, the unit is stopped). A shutdown of
WebSSH stops the engine but leaves the jobs running; their outcome is
collected after the next start. `active.abandon` carries the difference
from `Shutdown` to the step. The stop is written to the job's row
(`cancel_requested`) before it is sent. A stop that does not reach the
host, and a stop of a run that no longer runs after a restart of WebSSH,
leave the mark; `Reconcile` then sends the cancel first and collects the
step as cancelled. `AUTOMATION_DETACHED_STEPS=false` turns detached steps
off for operators who do not want files and units on their hosts.

**Parallel hosts.** The hosts of a run work in parallel, at most
`AUTOMATION_MAX_PARALLEL_HOSTS` (1 to 16, default 4); 1 is the old order,
except that the host that runs WebSSH still comes last.
Steps within a host stay sequential. Stop on error stops the start of
further hosts, hosts already working finish. A review that no longer holds
stops the start for all hosts and marks the remaining ones skipped with the
reason, as before. While another host of the run holds an SSH session, a
refused `ssh_session` reservation waits for it instead of failing. With
more than one host at a time the output budget of the run is split into
equal shares per host, so the kept output does not depend on timing; one
host at a time keeps the shared budget in host order. The record is
changed under the run's lock, and writes of the record are serialized so a
stale snapshot never overwrites a newer one.

**The host that runs WebSSH** runs last and alone. It is known from the
mark `runs_webssh` of the saved host, from an earlier probe
(`automation_self_hosts`), or from the probe of the current run, in which
case the host gives up its slot and waits for the others. The probe needs
no privileges: the boot id of the host must equal WebSSH's
(`/proc/sys/kernel/random/boot_id` is the same inside a container and on its
host), and then either a process of WebSSH's container must be visible
(`grep -F <id> /proc/[0-9]*/cgroup`; the id comes from WebSSH's own
`/proc/self/mountinfo` or `/proc/self/cgroup`), or, outside a container,
WebSSH's own pid with its start time. A container on the same host that has
its own pid namespace, like the test lab, is not taken for it. The review
and the schedule review show a warning for such hosts.

## Security model

- The launcher, collector and cancel programs are fixed text that travels
  on stdin to `sh`; their arguments are Words, the command is one word
  quoted with `SingleQuote`. No user text is on a command line WebSSH
  builds, in a file name, a unit name or a unit description.
- The command is stored in the job directory, readable only by the
  account; while it runs it is in the process list, as before. Saved
  passwords are never written: sudo steps keep `sudo -n`. The output is
  redacted as before when it is collected.
- Jobs are kept only where nobody else can replace a directory: the job
  directory and the directories above it up to the home directory must
  belong to the account (or root) and not be writable by other accounts
  (group write only for the account's primary group). The root runner of
  a system unit checks again that the job directory belongs to the sudo
  caller and is not a link. The account itself could redirect the root
  runner's writes with a symlink, but it may already run any command as
  root through `sudo -n sh`, so this grants nothing new.
- The runner deletes the command file right after reading it.
- A cancel signals only a job of the current boot whose runner still
  runs, and only the session the runner started (a child of the runner
  that leads its session): after a reboot of the host or the death of the
  runner, the recorded pids may name other processes. A sudo step's
  signals, the time limit's included, go through `sudo -n` because the
  account cannot signal a process that runs as root.
- A sudo step in a system unit is started by systemd: the sudo log records
  the launcher, not the step's command, and sudo's I/O log and
  `secure_path` do not apply to it.
- Removal acts only on directories named `webssh-job-*` below the job
  directory; the sweep only on those older than seven days whose step ended
  or was lost. Names are checked by pattern in Go and in the programs.
- The collection after a restart uses the saved host as stored now and
  only while it has the run's endpoint and an assigned saved password, the
  account is neither locked nor removed, with the host key trust and quotas
  of a run. It reads, ends (after a stop) and removes the job; it never
  starts anything.
- The probe reads only world-readable files below `/proc`. WebSSH's
  container id reaches `grep` on stdin, not as an argument other accounts
  could read in the process list. The host learns WebSSH's boot id,
  container id, pid and start time; a host that answers "runs WebSSH"
  falsely only delays its own run and adds a warning.

## Alternatives considered

- **`nohup` around the runner.** `setsid` already removes the runner from
  the session; `nohup` would make the step ignore SIGHUP, which changes the
  step. Not used.
- **`systemd-run --user` without lingering.** The user manager ends with
  the last session and takes its units along. Used only for lingering
  accounts.
- **Keep the timeout in WebSSH only.** A step would outlive its limit
  while WebSSH is down. The runner enforces it.
- **A marker file that WebSSH writes on its host.** It needs a bind mount
  of a host path into the container, which the deployment does not have.
  The kernel's boot id and `/proc` need nothing.
- **`docker inspect` on the target.** Needs access to the Docker socket,
  that is root. Not used.

## Consequences

- A run makes more exec requests: a probe per host, and per step a start,
  at least one collection and a removal.
- Records of 3.4.3 can carry the step members `execution` and `recovered`.
  3.4.3 reads every older record and every schedule unchanged.
- The schema of owner `automation` gains version 3 (`automation_jobs`,
  `automation_self_hosts`), the hosts schema version 3 (`runs_webssh`). An
  older release refuses a database at a newer schema version, so an
  image-only rollback from 3.4.3 to 3.4.2 does not start; the way back is
  the backup taken before the upgrade. 3.4.2 would also refuse run records
  with the new members.
- Limits: Linux targets only for detached steps; the collection after a
  restart ends after 24 hours; a reboot of the target during a step leaves
  it unknown (`run_interrupted`); on the `setsid` path, logind with
  `KillUserProcesses=yes` ends the runner with the session; the own-host
  probe does not see the container behind `hidepid`; the system unit path
  is covered by tests with stand-ins for sudo and systemd, not by a lab
  host with systemd. The step's
  environment is the login shell's with the session's `PATH`, without the
  variables only sshd sets.
