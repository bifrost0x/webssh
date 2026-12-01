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
  step says `"execution": "attached"`.

The runner writes the step's output (at most 128 KiB per stream, the rest
drained), its exit status and the mechanism into
`~/.local/state/webssh-jobs/webssh-job-<run>-t<host>-s<step>-<random>`
(mode 0700). It enforces the step's time limit itself, SIGTERM then
SIGKILL after ten seconds, so a step ends even when WebSSH is gone. After
the time limit or a stop, the runner writes the exit status only once the
step's process group is gone, killing what is left after the grace. The
result is stored in the run record before the job's directory and row are
removed. The runner records the step's start and end on the host clock
(`t1`, `t2`); a step's duration is that run time, also for a step collected
long after its end, and the run's `finished_at` moves to the end of the
last collected step. Without the stamps the duration is the time WebSSH
measured, capped at the history's limit of 1801 seconds. A step that
`sudo -n` refuses starts nothing and has no `execution`. The
engine collects with long polls (ten seconds each), reconnects after a lost
connection with growing pauses, and removes the directory after the outcome
is in the run record. Before the start reaches the host, the engine writes
a row to `automation_jobs` of the jobs database (see "The way back to
3.4.2"); a restart of WebSSH therefore knows every job
it may have started. `Reconcile` runs right after the start, for all
open hosts in parallel (at most `AUTOMATION_MAX_PARALLEL_HOSTS`; a
collection waits up to a minute for the user's background job and SSH
session), then every two minutes for what is left; a stop of a run whose
job is still on its host after a restart starts a pass at once. A pass
signs in to the saved host (same address, port and user as the
run, current saved password still assigned, automation enabled), waits a
bounded time, writes the outcome into the run record, marks the step
`"recovered": true`, recomputes the host's and the run's outcome, and removes the job.
After 24 hours it gives up and removes the job's directory when it can
still sign in. A collected step ends the host's part of the run: its later
steps and the hosts not started yet are skipped, and the host and the run
are unknown (`run_interrupted`) unless the user stopped them. The later
steps are not run after the restart: that would be work outside the
reviewed run, its grant and its deadline, possibly right after a step
that restarted WebSSH. A sign-in that the host refuses (authentication,
an answer nobody can give, a host key without trust) is not repeated
every pass: the endpoint waits ten minutes, then twice as long after each
further refusal, up to six hours; the first refusal is audited
(`AUTOMATION_JOB_COLLECTION_REFUSED`) and Runs shows the host as needing
attention (`collection_attention`, an answer member that is never
stored). The waiting is kept in memory, so the jobs database keeps its
schema. The live redial of a run stops at such a refusal as well. The end
of a collected run is the job's start on WebSSH's clock plus the run time
the host measured, at most the time of the collection. A job keeps the
incarnation of its account: for a removed account, or one whose id now
belongs to a new account, nobody signs in and the job is given up (its
saved passwords went with the account; the directory ages out on the
host). For a locked account the job is ended on the host, as a stop by the
user ends it, and collected as cancelled: a lock is how an administrator
stops what an account does, and work it started must not go on until the
account is unlocked. An outcome whose run left the history meanwhile (for
example deleted by 3.4.2 after a way back) is not stored; the collection
writes `AUTOMATION_STEP_COLLECTED_WITHOUT_RUN` to the audit log instead.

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
Steps within a host stay sequential. With stop on error the first host
runs alone (the canary) and the others start only after it succeeded; a
failed host stops the start of further hosts, hosts already working
finish. The host that runs WebSSH is never the canary. A review that no longer holds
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
(`automation_self_hosts`, for seven days, and only when it is newer than
the last save of the host with the mark off, so a stale finding never
overrides the user's "no"), or from the probe of the current run, in which
case the host gives up its slot and waits for the others. The probe needs
no privileges: the boot id of the host must equal WebSSH's
(`/proc/sys/kernel/random/boot_id` is the same inside a container and on its
host), and then either a process of WebSSH's container must be visible
(`grep -F <id> /proc/[0-9]*/cgroup`; the id comes from WebSSH's own
`/proc/self/mountinfo` or `/proc/self/cgroup`), or, outside a container,
WebSSH's own pid with its start time. A container on the same host that has
its own pid namespace, like the test lab, is not taken for it. The review
and the schedule review show a warning for such hosts.

## The way back to 3.4.2

3.4.2 must start and work on a database that 3.4.3 has used, without a
restore. What 3.4.2 refuses, and where 3.4.3 keeps its data instead:

- **Schema versions.** At the start, `store.Apply` stops when the ledger
  has more migrations for an owner than the code knows ("database is at
  version 3, code knows 2"). The schemas of `automation` and `hosts` stay
  at version 2.
- **Unknown schema objects.** 3.4.2 starts with tables it does not know,
  but its restore compares the restored database with the schema it builds
  itself and refuses any extra object; a backup that 3.4.2 takes after the
  way back would not restore. So the main database gains no table, column
  or index. `automation_jobs`, `automation_self_hosts` and
  `automation_step_facts` live in a database of their own,
  `DATA_DIR/go/automation-jobs.db` (`automation.JobsSchema`), which 3.4.2
  never opens and which backups do not include: after a restore, its rows
  of runs that are no longer in the history are removed, and open jobs are
  collected or given up as after a restart.
- **Unknown members of a run record.** 3.4.2 reads the history strictly;
  one record with an unknown member makes the whole history unavailable.
  The stored record keeps the members of 3.4.2; `execution` and
  `recovered` are rows of `automation_step_facts`, joined when the history
  is read, and removed with the run (deleted, trimmed, removed with its
  account) by the tidy pass of `Reconcile`.
- **Without the jobs database.** When `automation-jobs.db` cannot be
  opened, WebSSH starts anyway and logs why: steps run in the SSH session
  (as with `AUTOMATION_DETACHED_STEPS=false`) and step details and probe
  findings are not kept. The file may be deleted; WebSSH creates it again,
  and steps still open on hosts are then no longer collected (their
  directories age out after two days).
- **The mark `runs_webssh`.** It is a field of the saved host without a
  column of its own: the hosts store keeps fields it has no column for in
  `legacy_extra`, which 3.4.2 reads and writes back unchanged, also when it
  edits the host.

What 3.4.2 does with the data of 3.4.3: a step that was still on its host
when 3.4.3 stopped is recorded by 3.4.2 as interrupted (unknown), as every
run that was not finished; its job keeps running on the host. Back on
3.4.3, `Reconcile` collects it within 24 hours of its start. 3.4.2 ignores
`AUTOMATION_DETACHED_STEPS` and `AUTOMATION_MAX_PARALLEL_HOSTS`.

A later release that has to change the schema of the main database breaks
this way back; that is a decision of its own and needs its release notes
to say so.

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
  runner, the recorded pids may name other processes. The runner's own
  time limit and stop signal the step's process group only, never a bare
  pid, for the same reason. A sudo step's
  signals, the time limit's included, go through `sudo -n` because the
  account cannot signal a process that runs as root.
- A sudo step in a system unit is started by systemd: the sudo log records
  the launcher, not the step's command, and sudo's I/O log and
  `secure_path` do not apply to it.
- Removal acts only on directories named `webssh-job-*` below the job
  directory; the sweep only on those older than two days whose step ended
  or was lost. It runs with the probe of a run and with every removal of
  a job, so a directory is gone at the next contact with the host. Names are checked by pattern in Go and in the programs.
- The collection after a restart uses the saved host as stored now and
  only while it has the run's endpoint and an assigned saved password and
  the account has the incarnation the job was started with (for a locked
  account only to end the job), with the host key trust and quotas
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
- **The new tables in the main database.** At a new schema version 3.4.2
  does not start; without one (tables created outside the ledger) 3.4.2
  starts, but its restore refuses its own backups of that database, and a
  new owner name makes 3.4.2 refuse to take a backup at all. The jobs
  database avoids all three.
- **`docker inspect` on the target.** Needs access to the Docker socket,
  that is root. Not used.

## Consequences

- A run makes more exec requests: a probe per host, and per step a start,
  at least one collection and a removal.
- The answers of 3.4.3 can carry the step members `execution` and
  `recovered`; the stored run records keep the members of 3.4.2. 3.4.3
  reads every older record and every schedule unchanged.
- An image-only return to 3.4.2 keeps working (below), and
  `tests/image/rollback.sh` checks it with the released image in CI.
- Limits: Linux targets only for detached steps; the collection after a
  restart ends after 24 hours; a reboot of the target during a step leaves
  it unknown (`run_interrupted`); on the `setsid` path, logind with
  `KillUserProcesses=yes` ends the runner with the session; the own-host
  probe does not see the container behind `hidepid`; the system unit path
  is covered by tests with stand-ins for sudo and systemd, not by a lab
  host with systemd. The step's
  environment is the login shell's with the session's `PATH`, without the
  variables only sshd sets.
