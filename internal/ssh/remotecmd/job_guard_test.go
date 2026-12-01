package remotecmd_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// foreign starts a process in its own process group that no job owns.
func foreign(t *testing.T) *exec.Cmd {
	t.Helper()
	p := exec.Command("sleep", "30")
	p.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-p.Process.Pid, syscall.SIGKILL)
		_ = p.Wait()
	})
	return p
}

func running(p *exec.Cmd) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(p.Process.Pid) + "/stat")
	if err != nil {
		return false
	}
	f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	return len(f) > 0 && f[0] != "Z"
}

// A cancel never signals what the recorded pids name once the job's
// runner is gone or the host restarted: they may belong to other
// processes by now.
func TestJobCancelSparesOtherProcesses(t *testing.T) {
	t.Parallel()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Skip("no boot id")
	}
	cases := map[string]func(dir string, other int){
		"runner gone": func(dir string, other int) {
			write(t, dir, "boot", string(boot))
			write(t, dir, "pid", "999999999\n")
		},
		"host restarted": func(dir string, other int) {
			write(t, dir, "boot", "00000000-0000-0000-0000-000000000000\n")
			write(t, dir, "pid", strconv.Itoa(other)+"\n")
		},
		"pid reused by another session": func(dir string, other int) {
			// The runner is alive, but the recorded step pid now names a
			// process the runner did not start.
			write(t, dir, "boot", string(boot))
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLocal(t)
			job := testJobName()
			dir := filepath.Join(l.home, ".local/state/webssh-jobs", job)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			other := foreign(t)
			write(t, dir, "cpid", strconv.Itoa(other.Process.Pid)+"\n")
			write(t, dir, "rc", "")
			setup(dir, other.Process.Pid)
			if name == "pid reused by another session" {
				// A stand-in runner whose command line holds the directory.
				// A loop, so the shell does not exec into sleep and lose
				// its command line.
				r := exec.Command("/bin/sh", "-c", "while :; do sleep 1; done", "runner", dir)
				if err := r.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = r.Process.Kill(); _ = r.Wait() })
				write(t, dir, "pid", strconv.Itoa(r.Process.Pid)+"\n")
				waitCmdline(t, r.Process.Pid, dir)
			}
			c, err := remotecmd.JobCancel(job, remotecmd.JobSetsid, false, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := remotecmd.Run(t.Context(), l, c); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			if !running(other) {
				t.Fatal("the cancel signalled a process the job does not own")
			}
		})
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitCmdline(t *testing.T, pid int, want string) {
	t.Helper()
	for range 100 {
		b, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		if strings.Contains(string(b), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("stand-in runner did not start")
}

// Jobs are kept only in directories nobody else can replace: a home
// directory other accounts can write to leaves the steps in the session.
func TestJobsNeedAPrivateDirectory(t *testing.T) {
	t.Parallel()
	l := newLocal(t)
	if err := os.Chmod(l.home, 0o777); err != nil { // #nosec G302 -- the unsafe home under test
		t.Fatal(err)
	}
	c, _ := remotecmd.JobProbe(remotecmd.SelfMatch{})
	res, err := remotecmd.Run(t.Context(), l, c)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := remotecmd.ParseJobProbe(res); !ok || p.User != remotecmd.JobNone || p.Root != remotecmd.JobNone {
		t.Fatalf("probe of an unsafe home: %+v %v %q", p, ok, res.Stdout)
	}
	start, _ := remotecmd.JobStart(remotecmd.JobSpec{Name: testJobName(), Mechanism: remotecmd.JobSetsid, Timeout: time.Minute, Grace: time.Second}, "true")
	res, err = remotecmd.Run(t.Context(), l, start)
	if s := remotecmd.ParseJobStart(res); err != nil || s.Outcome != remotecmd.JobUnavailable {
		t.Fatalf("start in an unsafe home: %+v %v %q", s, err, res.Stdout)
	}
	// A job directory that was replaced by a link is refused as well.
	if err := os.Chmod(l.home, 0o700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(l.home, ".local/state/webssh-jobs")
	if err := os.RemoveAll(base); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), base); err != nil {
		t.Fatal(err)
	}
	res, _ = remotecmd.Run(t.Context(), l, start)
	if s := remotecmd.ParseJobStart(res); s.Outcome != remotecmd.JobUnavailable {
		t.Fatalf("start with a linked job directory: %+v %q", s, res.Stdout)
	}
}

// The runner's watchdog and its stop signal only the step's process
// group. Once the group is gone, the step's pid may name another process:
// it is never signalled on its own.
func TestJobRunnerSignalsOnlyTheGroup(t *testing.T) {
	t.Parallel()
	c, err := remotecmd.JobStart(remotecmd.JobSpec{Name: "webssh-job-0123456789ab-t1-s1-89abcdef", Mechanism: remotecmd.JobSetsid,
		Timeout: time.Second, Grace: time.Second}, "true")
	if err != nil {
		t.Fatal(err)
	}
	var k string
	for line := range strings.Lines(string(c.Stdin)) {
		if strings.HasPrefix(line, "k='") {
			k = line
		}
	}
	if k == "" {
		t.Fatal("no signal command in the runner")
	}
	// A process in this test's group: its pid names no process group.
	p := exec.Command("sleep", "30")
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = p.Process.Kill()
		_ = p.Wait()
	})
	sh := exec.Command("/bin/sh", "-c", `eval "$K"; sh -c "$k" webssh-job TERM "$1"; exit 0`, "test", strconv.Itoa(p.Process.Pid)) // #nosec G204 -- fixed test program
	sh.Env = append(os.Environ(), "K="+k)
	if out, err := sh.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	time.Sleep(200 * time.Millisecond)
	if !running(p) {
		t.Fatal("the runner signalled a pid that leads no process group")
	}
}
