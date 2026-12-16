package automation

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// A sudo step that sudo -n refuses (a password is required) starts
// nothing: it fails with sudo's message, as in 3.4.2, and has no
// execution.
func TestRefusedSudoStepHasNoExecution(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("the system unit path needs a host with systemd")
	}
	hw := newHostWorld(t, 1)
	shim := filepath.Join(hw.root, "bin")
	for name, body := range map[string]string{
		"sudo":      "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n",
		"systemctl": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(shim, name), []byte(body), 0o700); err != nil { // #nosec G306 -- test shim must be executable
			t.Fatal(err)
		}
	}
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	book := `{"name":"Sudo","stop_on_error":true,"steps":[{"name":"s0","command":"true","timeout":60,"sudo":true}]}`
	r := finished(t, s, startRun(t, s, book, "h1").ID, 30*time.Second)
	st := r.Targets[0].Steps[0]
	if st.Status != StatusFailed || deref(st.Reason) != "nonzero_exit" || !strings.Contains(st.Stderr, "a password is required") {
		t.Fatalf("refused sudo step: %+v", st)
	}
	if st.Execution != "" {
		t.Fatalf("refused sudo step has execution %q", st.Execution)
	}
	stored, err := s.Run(t.Context(), owner, r.ID)
	if err != nil || stored.Targets[0].Steps[0].Execution != "" {
		t.Fatalf("stored refused step: %+v %v", stored.Targets[0].Steps[0], err)
	}
	if len(hw.jobDirs("h1.test")) != 0 {
		t.Fatal("job directory left behind")
	}
}

// After a restart the open jobs of several hosts are collected in one
// pass, in parallel: the pass takes about one host's wait, not the sum.
func TestReconcileCollectsHostsInParallel(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	s1 := newHostService(t, hw, nil, 3, remotecmd.SelfMatch{})
	r := startRun(t, s1, runbookJSON("Wide", false, "sleep 3; echo done"), "h1", "h2", "h3")
	waitFor(t, "the jobs", func() bool {
		return len(hw.jobDirs("h1.test"))+len(hw.jobDirs("h2.test"))+len(hw.jobDirs("h3.test")) == 3
	})
	if err := s1.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the steps to end", func() bool {
		n := 0
		for _, h := range []string{"h1.test", "h2.test", "h3.test"} {
			for _, d := range hw.jobDirs(h) {
				if b, _ := os.ReadFile(filepath.Join(d, "rc")); len(b) > 0 {
					n++
				}
			}
		}
		return n == 3
	})
	// Each collection takes two seconds on its host; one after the other
	// they would take at least six. The limit leaves a busy machine room.
	hw.mu.Lock()
	hw.open, hw.maxOpen = 0, 0
	hw.onExec = func(program []byte) {
		if bytes.Contains(program, []byte("collect: the state of a job")) {
			time.Sleep(2 * time.Second)
		}
	}
	hw.mu.Unlock()
	s2 := newHostService(t, hw, s1.o.DB, 3, remotecmd.SelfMatch{})
	began := time.Now()
	if n := s2.Reconcile(t.Context()); n != 0 {
		t.Fatalf("%d jobs still open after one pass", n)
	}
	took := time.Since(began)
	hw.mu.Lock()
	most := hw.maxOpen
	hw.mu.Unlock()
	if most < 2 || took > 5*time.Second {
		t.Fatalf("one pass took %v with at most %d connections: the hosts were collected one after the other", took, most)
	}
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i, tg := range got.Targets {
		if st := tg.Steps[0]; st.Status != StatusSucceeded || !st.Recovered {
			t.Fatalf("host %d: %+v", i, st)
		}
	}
}

// A stop of a run whose job is still on its host after a restart reaches
// the host at once, without waiting for the next pass.
func TestStopAfterRestartIsDeliveredAtOnce(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "sleep 60")
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	if err := s2.Cancel(t.Context(), owner, r.ID, false); err != nil {
		t.Fatal(err)
	}
	// The outcome is stored first, then the job is removed from the host.
	waitFor(t, "the stop on the host", func() bool {
		got, err := s2.Run(t.Context(), owner, r.ID)
		return err == nil && got.Targets[0].Steps[0].Status == StatusCancelled &&
			len(hw.jobDirs("h1.test")) == 0 && openJobCount(t, s2) == 0
	})
}
