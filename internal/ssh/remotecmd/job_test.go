package remotecmd_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// localExec runs a command line with sh on this machine, as sshd runs an
// exec request for an account whose login shell is sh. Each command runs
// in its own process group, which ends with the command: a step that is
// still part of it dies with the "session".
type localExec struct {
	home string
	path string   // PATH of the account; the PATH of this process when empty
	env  []string // more variables
}

func (l localExec) Exec(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	cmd := exec.Command("/bin/sh", "-c", line) // #nosec G204 -- test of fixed job programs
	path := l.path
	if path == "" {
		path = os.Getenv("PATH")
	}
	cmd.Env = append([]string{"HOME=" + l.home, "SHELL=/bin/sh", "PATH=" + path}, l.env...)
	cmd.Dir = l.home
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		return -1, ctx.Err()
	}
	// The session ends: whatever is left in its process group goes.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return exit.ExitCode(), nil
	}
	return 0, err
}

func newLocal(t *testing.T) localExec {
	t.Helper()
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not installed")
	}
	return localExec{home: t.TempDir()}
}

var jobSeq atomic.Int64

func testJobName() string {
	n := jobSeq.Add(1)
	return "webssh-job-0123456789ab-t" + strconv.Itoa(int(n%100)) + "-s0-89abcdef"
}

func startJob(t *testing.T, l localExec, name, command string, timeout time.Duration) {
	t.Helper()
	c, err := remotecmd.JobStart(remotecmd.JobSpec{Name: name, Mechanism: remotecmd.JobSetsid, Timeout: timeout, Grace: time.Second}, command)
	if err != nil {
		t.Fatal(err)
	}
	res, err := remotecmd.Run(t.Context(), l, c)
	if err != nil {
		t.Fatal(err)
	}
	if s := remotecmd.ParseJobStart(res); s.Outcome != remotecmd.JobStarted || s.Mechanism != remotecmd.JobSetsid {
		t.Fatalf("start: %+v %q %q", s, res.Stdout, res.Stderr)
	}
}

func collect(t *testing.T, l localExec, name string, wait time.Duration) remotecmd.JobState {
	t.Helper()
	c, err := remotecmd.JobCollect(name, wait)
	if err != nil {
		t.Fatal(err)
	}
	res, err := remotecmd.Run(t.Context(), l, c)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := remotecmd.ParseJobCollect(res)
	if !ok {
		t.Fatalf("collect answer: %q %q", res.Stdout, res.Stderr)
	}
	return s
}

func until(t *testing.T, l localExec, name string, max time.Duration) remotecmd.JobState {
	t.Helper()
	deadline := time.Now().Add(max)
	for {
		s := collect(t, l, name, 2*time.Second)
		if s.State != remotecmd.JobRunning || time.Now().After(deadline) {
			return s
		}
	}
}

func TestJobOutlivesTheSession(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	// The step outlives the exec request that started it and the process
	// group of that request, which localExec kills.
	startJob(t, l, name, "echo begin; sleep 1; echo end >&2; exit 4", 30*time.Second)
	if s := collect(t, l, name, 0); s.State != remotecmd.JobRunning {
		t.Fatalf("state right after the start: %+v", s)
	}
	s := until(t, l, name, 20*time.Second)
	if s.State != remotecmd.JobDone || !s.HasExit || s.Exit != 4 || string(s.Stdout) != "begin\n" || string(s.Stderr) != "end\n" || s.TimedOut ||
		s.Mechanism != remotecmd.JobSetsid {
		t.Fatalf("outcome: %+v", s)
	}
	rm, _ := remotecmd.JobRemove(name)
	if _, err := remotecmd.Run(t.Context(), l, rm); err != nil {
		t.Fatal(err)
	}
	if s := collect(t, l, name, 0); s.State != remotecmd.JobMissing {
		t.Fatalf("after removal: %+v", s)
	}
}

func TestJobRunsTheLoginShellWithTheCommand(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	// printf, not echo: dash's echo would turn the \0 of the command
	// line into a NUL byte.
	own := `line=$(tr '\0' '|' </proc/$$/cmdline); printf '%s\n' "$line"; pwd; umask`
	startJob(t, l, name, own, 30*time.Second)
	s := until(t, l, name, 20*time.Second)
	lines := strings.Split(string(s.Stdout), "\n")
	if s.State != remotecmd.JobDone || s.Exit != 0 || len(lines) < 3 || !strings.HasSuffix(lines[0], "|-c|"+own+"|") || lines[1] != l.home {
		t.Fatalf("outcome: %+v", s)
	}
	if lines[2] == "0077" {
		t.Errorf("the step runs with the job's private umask")
	}
	// The command, which may hold secrets, is not kept once the runner
	// read it.
	if _, err := os.Stat(filepath.Join(l.home, ".local/state/webssh-jobs", name, "cmd")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("command file still on the host: %v", err)
	}
	info, err := os.Stat(filepath.Join(l.home, ".local/state/webssh-jobs", name))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("job directory mode: %v %v", info.Mode(), err)
	}
}

func TestJobCancelEndsTheStep(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	marker := filepath.Join(l.home, "after")
	startJob(t, l, name, "trap 'exit 9' TERM; sleep 30 & wait; touch "+marker, 60*time.Second)
	time.Sleep(300 * time.Millisecond)
	c, err := remotecmd.JobCancel(name, remotecmd.JobSetsid, false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := remotecmd.Run(t.Context(), l, c); err != nil {
		t.Fatal(err)
	}
	s := until(t, l, name, 10*time.Second)
	if s.State != remotecmd.JobDone || s.Exit != 9 || time.Since(began) > 8*time.Second {
		t.Fatalf("cancelled job: %+v after %v", s, time.Since(began))
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the step went on after the cancel")
	}
}

func TestJobTimeLimitAndOutputCap(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	slow := testJobName()
	startJob(t, l, slow, "echo begin; trap '' TERM; sleep 30", time.Second)
	s := until(t, l, slow, 15*time.Second)
	if s.State != remotecmd.JobDone || !s.TimedOut || string(s.Stdout) != "begin\n" || s.Exit == 0 {
		t.Fatalf("timed out job: %+v", s)
	}
	big := testJobName()
	startJob(t, l, big, "head -c 300000 /dev/zero | tr '\\0' x; echo tail >&2", 30*time.Second)
	s = until(t, l, big, 15*time.Second)
	if s.State != remotecmd.JobDone || s.Exit != 0 || !s.Over[0] || s.Over[1] || len(s.Stdout) != remotecmd.JobStreamBytes || string(s.Stderr) != "tail\n" {
		t.Fatalf("large output: state %s over %v len %d %q", s.State, s.Over, len(s.Stdout), s.Stderr)
	}
	out, err := os.ReadFile(filepath.Join(l.home, ".local/state/webssh-jobs", big, "out"))
	if err != nil || len(out) != remotecmd.JobStreamBytes+1 {
		t.Fatalf("the host keeps more than the cap: %d %v", len(out), err)
	}
}

func TestJobLostWhenTheRunnerDies(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	startJob(t, l, name, "echo partial; sleep 30", 60*time.Second)
	dir := filepath.Join(l.home, ".local/state/webssh-jobs", name)
	var pid, cpid int
	for range 50 {
		pid, _ = readPID(filepath.Join(dir, "pid"))
		cpid, _ = readPID(filepath.Join(dir, "cpid"))
		if pid > 0 && cpid > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pid <= 1 || cpid <= 1 {
		t.Fatalf("runner pids %d %d", pid, cpid)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	_ = syscall.Kill(-cpid, syscall.SIGKILL)
	s := until(t, l, name, 10*time.Second)
	if s.State != remotecmd.JobLost || s.HasExit {
		t.Fatalf("lost job: %+v", s)
	}
}

func readPID(path string) (int, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- test directory
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(string(bytes.TrimSpace(b)))
}

func TestJobProbe(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	c, err := remotecmd.JobProbe(remotecmd.SelfMatch{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := remotecmd.Run(t.Context(), l, c)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := remotecmd.ParseJobProbe(res)
	if !ok || p.User == remotecmd.JobNone || p.Root == remotecmd.JobNone || p.Self {
		t.Fatalf("probe: %+v %v %q", p, ok, res.Stdout)
	}
	// This process, described by its pid and start time, is found.
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	stat, _ := os.ReadFile("/proc/self/stat")
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	self := remotecmd.SelfMatch{BootID: strings.TrimSpace(string(boot)), PID: os.Getpid(), StartTicks: fields[19]}
	c, _ = remotecmd.JobProbe(self)
	res, _ = remotecmd.Run(t.Context(), l, c)
	if p, ok := remotecmd.ParseJobProbe(res); !ok || !p.Self {
		t.Fatalf("own host not found: %+v %q", p, res.Stdout)
	}
	self.StartTicks = "1"
	c, _ = remotecmd.JobProbe(self)
	res, _ = remotecmd.Run(t.Context(), l, c)
	if p, ok := remotecmd.ParseJobProbe(res); !ok || p.Self {
		t.Fatalf("another process taken for WebSSH: %+v", p)
	}
	// A sweep removes ended jobs older than two days, never others.
	base := filepath.Join(l.home, ".local/state/webssh-jobs")
	old, running, foreign := filepath.Join(base, "webssh-job-old"), filepath.Join(base, testJobName()), filepath.Join(base, "keep-me")
	for _, d := range []string{old, foreign} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(old, "rc"), []byte("0\n"), 0o600)
	past := time.Now().Add(-10 * 24 * time.Hour)
	for _, d := range []string{old, foreign} {
		_ = os.Chtimes(d, past, past)
	}
	name := filepath.Base(running)
	startJob(t, l, name, "sleep 5", 30*time.Second)
	time.Sleep(300 * time.Millisecond)
	_ = os.Chtimes(running, past, past)
	c, _ = remotecmd.JobProbe(remotecmd.SelfMatch{})
	if _, err := remotecmd.Run(t.Context(), l, c); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string]bool{old: false, running: true, foreign: true} {
		if _, err := os.Stat(d); (err == nil) != want {
			t.Errorf("%s present %v, want %v", filepath.Base(d), err == nil, want)
		}
	}
}

func TestJobCommandsRefuseBadInput(t *testing.T) {
	t.Parallel()
	spec := remotecmd.JobSpec{Name: "webssh-job-0123456789ab-t1-s1-89abcdef", Timeout: time.Second, Grace: time.Second}
	for _, bad := range []string{"", "a\x00b", "\xff", strings.Repeat("x", remotecmd.MaxShellCommand+1)} {
		if _, err := remotecmd.JobStart(spec, bad); err == nil {
			t.Errorf("JobStart(%q) accepted", bad[:min(len(bad), 8)])
		}
	}
	for _, name := range []string{"", "webssh-job-../../x", "other", "webssh-job-0123456789ab-t1-s1-89abcdef/.."} {
		if remotecmd.ValidJobName(name) {
			t.Errorf("name %q accepted", name)
		}
		if _, err := remotecmd.JobCollect(name, 0); err == nil {
			t.Errorf("JobCollect(%q) accepted", name)
		}
		if _, err := remotecmd.JobRemove(name); err == nil {
			t.Errorf("JobRemove(%q) accepted", name)
		}
	}
	// The command travels as one single-quoted word, never on the line.
	c, err := remotecmd.JobStart(spec, "echo 'it''s' $HOME; rm -rf /")
	if err != nil || strings.Contains(c.Line, "rm") || !bytes.Contains(c.Stdin, []byte(`cmd='echo '"'"'it'"'"''"'"'s'"'"' $HOME; rm -rf /'`)) {
		t.Fatalf("start command: %q %v", c.Line, err)
	}
	for _, out := range []string{"", "webssh-job started bogus\n", "ok\n", "webssh-job refused 0\n"} {
		if s := remotecmd.ParseJobStart(remotecmd.Result{Stdout: []byte(out)}); s.Outcome != "" {
			t.Errorf("start answer %q read as %+v", out, s)
		}
	}
	for _, out := range []string{"webssh-job done - 0 0 0 - - -\n", "webssh-job done 0 0 5 0 - - -\nabc", "webssh-job what\n", "webssh-job done 0 0 0 0 cron - -\n"} {
		if _, ok := remotecmd.ParseJobCollect(remotecmd.Result{Stdout: []byte(out)}); ok {
			t.Errorf("collect answer %q accepted", out)
		}
	}
}

// TestJobSystemdUserUnit runs where the account lingers, as on a
// workstation with a user manager: the step becomes a transient user unit
// and a cancel stops it.
func TestJobSystemdUserUnit(t *testing.T) {
	l := newLocal(t)
	u, _ := exec.Command("id", "-un").Output()
	if _, err := os.Stat("/var/lib/systemd/linger/" + strings.TrimSpace(string(u))); err != nil {
		t.Skip("no lingering user manager")
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("no systemd-run")
	}
	name := testJobName()
	c, err := remotecmd.JobStart(remotecmd.JobSpec{Name: name, Mechanism: remotecmd.JobSystemdUser, Timeout: time.Minute, Grace: time.Second},
		"echo unit; sleep 30")
	if err != nil {
		t.Fatal(err)
	}
	res, err := remotecmd.Run(t.Context(), l, c)
	if s := remotecmd.ParseJobStart(res); err != nil || s.Mechanism != remotecmd.JobSystemdUser {
		t.Fatalf("start: %+v %v %q", s, err, res.Stderr)
	}
	if s := collect(t, l, name, 0); s.State != remotecmd.JobRunning {
		t.Fatalf("unit state: %+v", s)
	}
	cancel, _ := remotecmd.JobCancel(name, remotecmd.JobSystemdUser, false, 2*time.Second)
	if _, err := remotecmd.Run(t.Context(), l, cancel); err != nil {
		t.Fatal(err)
	}
	s := until(t, l, name, 10*time.Second)
	if s.State != remotecmd.JobDone || s.Exit == 0 || string(s.Stdout) != "unit\n" {
		t.Fatalf("cancelled unit: %+v", s)
	}
	if out, _ := exec.Command("systemctl", "--user", "is-active", name+".service").Output(); strings.TrimSpace(string(out)) == "active" {
		t.Fatal("the unit is still active")
	}
}

// A runner that never started is reported once, and the answer makes sure
// it cannot start later.
func TestJobUnstarted(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	dir := filepath.Join(l.home, ".local/state/webssh-jobs", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	_ = os.WriteFile(filepath.Join(dir, "boot"), boot, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "t0"), []byte(strconv.FormatInt(time.Now().Unix()-120, 10)+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pid"), nil, 0o600)
	if s := collect(t, l, name, 0); s.State != remotecmd.JobUnstarted || s.HasExit {
		t.Fatalf("unstarted job: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(dir, "lock")); err != nil {
		t.Fatal("the lock that keeps the runner out is missing")
	}
}

// The host records the step's start and end: a step collected long after
// it ended reports its own run time.
func TestJobReportsItsRunTime(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	startJob(t, l, name, "sleep 1", 30*time.Second)
	until(t, l, name, 20*time.Second)
	time.Sleep(1500 * time.Millisecond)
	s := collect(t, l, name, 0)
	d, ok := s.RunTime(true)
	if s.State != remotecmd.JobDone || !ok || d < 900*time.Millisecond || d > 1900*time.Millisecond {
		t.Fatalf("run time %v %v of %+v", d, ok, s)
	}
}

// The start and end stamps exist before the runner writes them: the
// account creates them, so it can read them also when a runner as root
// (a system unit of a sudo step) writes them.
func TestJobStampsBelongToTheAccount(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	name := testJobName()
	startJob(t, l, name, "sleep 2", 30*time.Second)
	dir := filepath.Join(l.home, ".local/state/webssh-jobs", name)
	for _, f := range []string{"t1", "t2"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("stamp %s not created at the start: %v", f, err)
		}
	}
	if s := until(t, l, name, 20*time.Second); s.State != remotecmd.JobDone || s.Ended.IsZero() {
		t.Fatalf("job: %+v", s)
	}
}

func TestJobCollectStamps(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line    string
		ok      bool
		run     time.Duration
		precise bool
	}{
		{"webssh-job done 0 0 0 0 setsid 100.25 102.5", true, 2250 * time.Millisecond, true},
		{"webssh-job done 0 0 0 0 setsid 100 103", true, 3 * time.Second, false},
		{"webssh-job done 0 0 0 0 setsid - -", true, 0, false},
		// BusyBox date prints "%s.%N" with an empty fraction.
		{"webssh-job done 0 0 0 0 setsid 100. 103.", true, 3 * time.Second, false},
		{"webssh-job done 0 0 0 0 setsid 100.x 102", false, 0, false},
		{"webssh-job done 0 0 0 0 setsid 100.+5 102", false, 0, false},
		{"webssh-job done 0 0 0 0 setsid +100 102", false, 0, false},
		{"webssh-job done 0 0 0 0 setsid . 102", false, 0, false},
		{"webssh-job done 0 0 0 0 setsid 100.1234567890 102", false, 0, false},
		{"webssh-job done 0 0 0 0 setsid", false, 0, false},
	} {
		s, ok := remotecmd.ParseJobCollect(remotecmd.Result{Stdout: []byte(c.line + "\n")})
		if ok != c.ok {
			t.Errorf("%q: ok %v", c.line, ok)
			continue
		}
		if !ok {
			continue
		}
		d, has := s.RunTime(true)
		if d != c.run || has != (c.run > 0) || s.Precise != c.precise {
			t.Errorf("%q: %v %v precise %v", c.line, d, has, s.Precise)
		}
		if _, fine := s.RunTime(false); fine && !c.precise {
			t.Errorf("%q: whole seconds counted without coarse", c.line)
		}
	}
}

// The runner stamps with "date +%s.%N". The stamps below are what date
// printed on the lab hosts and older systems: GNU date (Debian, dash as
// sh), BusyBox 1.37 (Alpine: an empty fraction) and dates that print %N
// as text. Whatever date printed, a finished step is collected.
func TestJobCollectReadsTheStampsOfEveryDate(t *testing.T) {
	t.Parallel()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Skip("no boot id")
	}
	l := newLocal(t)
	for i, c := range []struct {
		t1, t2  string
		run     time.Duration
		precise bool
	}{
		{"1796106060.662912914\n", "1796106062.912912914\n", 2250 * time.Millisecond, true}, // GNU coreutils
		{"1796104389.\n", "1796104446.\n", 57 * time.Second, false},                         // BusyBox
		{"1796104389.%N\n", "1796104390.%N\n", time.Second, false},                          // date without %N
		{"1796104389.N\n", "1796104391.N\n", 2 * time.Second, false},                        // BSD style
		{"1796104389.1234567891234\n", "1796104390.1234567891234\n", time.Second, true},
		{"", "", 0, false}, // the runner never stamped
	} {
		name := "webssh-job-0123456789ab-t" + strconv.Itoa(i) + "-s9-0badcafe"
		dir := filepath.Join(l.home, ".local/state/webssh-jobs", name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for f, v := range map[string]string{"rc": "0\n", "boot": string(boot), "mech": "setsid\n", "out": "hello\n", "err": "",
			"t1": c.t1, "t2": c.t2} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(v), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s := collect(t, l, name, 0)
		d, has := s.RunTime(true)
		if s.State != remotecmd.JobDone || !s.HasExit || s.Exit != 0 || string(s.Stdout) != "hello\n" || d != c.run ||
			has != (c.run > 0) || s.Precise != c.precise {
			t.Errorf("stamps %q %q: %+v run %v %v", c.t1, c.t2, s, d, has)
		}
	}
}

// The removal of a job also removes what other jobs left on the host
// once WebSSH can no longer collect them: ended or lost more than two
// days ago. Newer jobs, running jobs and other directories stay.
func TestJobRemoveSweepsLeftJobs(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	base := filepath.Join(l.home, ".local/state/webssh-jobs")
	done, old, recent, foreign := testJobName(), filepath.Join(base, "webssh-job-old"), filepath.Join(base, "webssh-job-recent"),
		filepath.Join(base, "keep-me")
	running := testJobName()
	for _, d := range []string{filepath.Join(base, done), old, recent, foreign} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "rc"), []byte("0\n"), 0o600)
	}
	startJob(t, l, running, "sleep 5", 30*time.Second)
	time.Sleep(300 * time.Millisecond)
	threeDays, oneDay := time.Now().Add(-3*24*time.Hour), time.Now().Add(-20*time.Hour)
	for _, d := range []string{old, foreign, filepath.Join(base, running)} {
		_ = os.Chtimes(d, threeDays, threeDays)
	}
	_ = os.Chtimes(recent, oneDay, oneDay)
	c, err := remotecmd.JobRemove(done)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remotecmd.Run(t.Context(), l, c); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string]bool{filepath.Join(base, done): false, old: false, recent: true, foreign: true,
		filepath.Join(base, running): true} {
		if _, err := os.Stat(d); (err == nil) != want {
			t.Errorf("%s present %v, want %v", filepath.Base(d), err == nil, want)
		}
	}
}
