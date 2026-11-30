package remotecmd_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// Stand-ins for sudo and systemd on a host where the account may run
// "sudo -n" and systemd runs transient units: sudo runs the command as the
// same account (SUDO_UID set, as sudo sets it), systemd-run starts the
// unit's command in its own session and systemctl stop sends SIGTERM to
// it. They exercise the programs of the system unit path (root.sh, the
// unit stop of kill.sh) and the sudo signals of the runner; real privilege
// separation is covered by the lab.
const (
	sudoShim = `#!/bin/sh
[ "$1" = -n ] && shift
[ "$1" = -- ] && shift
SUDO_UID=${SHIM_SUDO_UID:-$(id -u)}
export SUDO_UID
echo "$*" | head -c 40 >>"$SHIM_LOG.sudo"
exec "$@"
`
	runShim = `#!/bin/sh
unit=
while [ $# -gt 0 ]; do
	case $1 in
	--unit=*) unit=${1#--unit=} ;;
	-p) shift ;;
	-*) ;;
	*) break ;;
	esac
	shift
done
setsid "$@" </dev/null >/dev/null 2>&1 &
echo "$!" >"$SHIM_LOG.$unit"
`
	ctlShim = `#!/bin/sh
[ "$1" = --user ] && shift
echo "$1 $2" >>"$SHIM_LOG"
u=${2%.service}
p=$(cat "$SHIM_LOG.$u" 2>/dev/null) && kill -TERM "$p" 2>/dev/null
exit 0
`
)

func withShims(t *testing.T) (localExec, string) {
	t.Helper()
	l := newLocal(t)
	bin := t.TempDir()
	for name, body := range map[string]string{"sudo": sudoShim, "systemd-run": runShim, "systemctl": ctlShim} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil { // #nosec G306 -- test shim must be executable
			t.Fatal(err)
		}
	}
	log := filepath.Join(t.TempDir(), "log")
	l.path = bin + ":" + os.Getenv("PATH")
	l.env = []string{"SHIM_LOG=" + log}
	return l, log
}

func startWith(t *testing.T, l localExec, spec remotecmd.JobSpec, command string) remotecmd.Started {
	t.Helper()
	c, err := remotecmd.JobStart(spec, command)
	if err != nil {
		t.Fatal(err)
	}
	res, err := remotecmd.Run(t.Context(), l, c)
	if err != nil {
		t.Fatal(err)
	}
	return remotecmd.ParseJobStart(res)
}

// A sudo step on a host with systemd runs as a transient system unit:
// started through sudo, ended by its time limit or by a cancel that also
// stops the unit.
func TestJobSystemUnit(t *testing.T) {
	t.Parallel()
	l, log := withShims(t)
	name := testJobName()
	spec := remotecmd.JobSpec{Name: name, Sudo: true, Mechanism: remotecmd.JobSystemd, Timeout: time.Minute, Grace: time.Second}
	if s := startWith(t, l, spec, "echo root; sleep 30"); s.Outcome != remotecmd.JobStarted || s.Mechanism != remotecmd.JobSystemd {
		t.Fatalf("start: %+v", s)
	}
	if s := collect(t, l, name, 0); s.State != remotecmd.JobRunning || s.Mechanism != "" && s.Mechanism != remotecmd.JobSystemd {
		t.Fatalf("unit state: %+v", s)
	}
	time.Sleep(300 * time.Millisecond)
	c, _ := remotecmd.JobCancel(name, remotecmd.JobSystemd, true, time.Second)
	if _, err := remotecmd.Run(t.Context(), l, c); err != nil {
		t.Fatal(err)
	}
	s := until(t, l, name, 10*time.Second)
	if s.State != remotecmd.JobDone || s.Exit == 0 || string(s.Stdout) != "root\n" || s.Mechanism != remotecmd.JobSystemd {
		t.Fatalf("cancelled unit: %+v", s)
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "stop "+name+".service") {
		t.Fatalf("the unit was not stopped: %q", b)
	}

	slow := testJobName()
	spec.Name, spec.Timeout = slow, time.Second
	if s := startWith(t, l, spec, "echo begin; trap '' TERM; sleep 30"); s.Mechanism != remotecmd.JobSystemd {
		t.Fatalf("start: %+v", s)
	}
	if s := until(t, l, slow, 15*time.Second); s.State != remotecmd.JobDone || !s.TimedOut || string(s.Stdout) != "begin\n" {
		t.Fatalf("timed out unit: %+v", s)
	}
}

// The root runner writes into the job directory, so it refuses one that
// is not the account's own; nothing starts.
func TestJobSystemUnitRefusesAForeignDirectory(t *testing.T) {
	t.Parallel()
	l, _ := withShims(t)
	l.env = append(l.env, "SHIM_SUDO_UID=4242")
	name := testJobName()
	s := startWith(t, l, remotecmd.JobSpec{Name: name, Sudo: true, Mechanism: remotecmd.JobSystemd, Timeout: time.Minute, Grace: time.Second}, "true")
	if s.Outcome != remotecmd.JobUnavailable {
		t.Fatalf("start into a foreign directory: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(l.home, ".local/state/webssh-jobs", name)); err == nil {
		t.Fatal("job directory left behind")
	}
}

// A sudo step without systemd runs through "sudo -n" under setsid; its
// time limit and a cancel signal it through sudo too, as the account
// could not signal a step that runs as root.
func TestJobSudoSetsid(t *testing.T) {
	t.Parallel()
	l, log := withShims(t)
	name := testJobName()
	spec := remotecmd.JobSpec{Name: name, Sudo: true, Mechanism: remotecmd.JobSetsid, Timeout: time.Second, Grace: time.Second}
	if s := startWith(t, l, spec, "echo begin; sleep 30"); s.Mechanism != remotecmd.JobSetsid {
		t.Fatalf("start: %+v", s)
	}
	if s := until(t, l, name, 15*time.Second); s.State != remotecmd.JobDone || !s.TimedOut || string(s.Stdout) != "begin\n" {
		t.Fatalf("timed out sudo step: %+v", s)
	}
	if b, _ := os.ReadFile(log + ".sudo"); strings.Count(string(b), "sh -c kill") == 0 {
		t.Fatalf("the time limit did not signal through sudo: %q", b)
	}
}
