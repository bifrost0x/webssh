package automation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/store/storetest"
)

// hostWorld is a world whose hosts are this machine: every saved host h<n>
// has its own home directory, and a connection runs the exec request with
// sh there, as sshd does for an account whose login shell is sh. Closing a
// connection, or its loss, kills what is left of each command's process
// group, like the end of an SSH session that took the command with it.
type hostWorld struct {
	*world
	root string
	path string

	mu       sync.Mutex
	cut      chan struct{} // closed while the network is down
	down     bool
	open     int
	maxOpen  int
	sessions int // ssh_session quota per user; 0 is unlimited
	held     int
	dials    int
	// onExec sees each program before the host runs it.
	onExec func(program []byte)
	// refuse, when set, is the error of every sign-in (a refused login).
	refuse error
}

func newHostWorld(t *testing.T, hosts int) *hostWorld {
	t.Helper()
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not installed")
	}
	w := newWorld()
	w.profiles, w.jumps, w.passwords, w.bindings = nil, nil, map[string]string{}, map[string]string{}
	w.trusted = map[string]bool{}
	for i := 1; i <= hosts; i++ {
		id := "h" + strconv.Itoa(i)
		w.profiles = append(w.profiles, `{"id":"`+id+`","name":"Host `+strconv.Itoa(i)+`","host":"`+id+`.test","port":22,"username":"ops","auth_type":"key","key_id":"k1","group":"Lab"}`)
		w.trusted[id+".test:22"] = true
	}
	hw := &hostWorld{world: w, root: t.TempDir(), cut: make(chan struct{})}
	// The test hosts have no systemd: a systemd-run that always fails
	// keeps the jobs out of this machine's user manager and takes the
	// fallback to setsid.
	shim := filepath.Join(hw.root, "bin")
	if err := os.MkdirAll(shim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shim, "systemd-run"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil { // #nosec G306 -- test shim must be executable
		t.Fatal(err)
	}
	hw.path = shim + ":" + os.Getenv("PATH")
	for i := 1; i <= hosts; i++ {
		if err := os.MkdirAll(hw.home("h"+strconv.Itoa(i)+".test"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return hw
}

func (hw *hostWorld) home(host string) string { return filepath.Join(hw.root, host) }

func (hw *hostWorld) jobDirs(host string) []string {
	dirs, _ := filepath.Glob(filepath.Join(hw.home(host), ".local/state/webssh-jobs/webssh-job-*"))
	return dirs
}

func (hw *hostWorld) setDown(down bool) {
	hw.mu.Lock()
	defer hw.mu.Unlock()
	if down && !hw.down {
		close(hw.cut)
	} else if !down && hw.down {
		hw.cut = make(chan struct{})
	}
	hw.down = down
}

func (hw *hostWorld) Dial(_ context.Context, t client.Target, ix client.Interaction) (Conn, error) {
	if _, ok := ix.(Unattended); !ok {
		return nil, errors.New("attended dial")
	}
	hw.mu.Lock()
	defer hw.mu.Unlock()
	if hw.down {
		return nil, fault.New(fault.Timeout, "")
	}
	hw.dials++
	if hw.refuse != nil {
		return nil, hw.refuse
	}
	hw.open++
	hw.maxOpen = max(hw.maxOpen, hw.open)
	return &hostConn{w: hw, home: hw.home(t.Hop.Host), cut: hw.cut}, nil
}

func (hw *hostWorld) Reserve(_ context.Context, kind string, _, _ int64) (func(), error) {
	hw.mu.Lock()
	defer hw.mu.Unlock()
	if kind == "ssh_session" && hw.sessions > 0 {
		if hw.held >= hw.sessions {
			return nil, fault.New(fault.Busy, "ssh_session quota exceeded (per_user limit 1)")
		}
		hw.held++
		return func() {
			hw.mu.Lock()
			hw.held--
			hw.mu.Unlock()
		}, nil
	}
	return func() {}, nil
}

func (hw *hostWorld) maxConnections() int {
	hw.mu.Lock()
	defer hw.mu.Unlock()
	return hw.maxOpen
}

type hostConn struct {
	w      *hostWorld
	home   string
	cut    chan struct{}
	closed sync.Once
}

func (c *hostConn) Exec(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	select {
	case <-c.cut:
		return -1, errors.New("connection lost")
	default:
	}
	c.w.mu.Lock()
	hook := c.w.onExec
	c.w.mu.Unlock()
	if hook != nil && stdin != nil {
		program, err := io.ReadAll(stdin)
		if err != nil {
			return -1, err
		}
		hook(program)
		stdin = bytes.NewReader(program)
	}
	cmd := exec.Command("/bin/sh", "-c", line) // #nosec G204 -- the test host runs the exec request
	cmd.Env = []string{"HOME=" + c.home, "SHELL=/bin/sh", "PATH=" + c.w.path, "SHARED=" + c.w.root}
	cmd.Dir = c.home
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	kill := func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	select {
	case err := <-done:
		kill()
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			return exit.ExitCode(), nil
		}
		return 0, err
	case <-ctx.Done():
		kill()
		<-done
		return -1, ctx.Err()
	case <-c.cut:
		kill()
		<-done
		return -1, errors.New("connection lost")
	}
}

func (c *hostConn) Close() error {
	c.closed.Do(func() {
		c.w.mu.Lock()
		c.w.open--
		c.w.mu.Unlock()
	})
	return nil
}

// jobsDBs pairs a main database with its jobs database, so a service
// started again on the same database (a restart) finds the open jobs.
var jobsDBs sync.Map

func jobsFor(t *testing.T, db *store.DB) *store.DB {
	t.Helper()
	if j, ok := jobsDBs.Load(db); ok {
		return j.(*store.DB)
	}
	j := storetest.Open(t, JobsSchema())
	jobsDBs.Store(db, j)
	t.Cleanup(func() { jobsDBs.Delete(db) })
	return j
}

func newHostService(t *testing.T, hw *hostWorld, db *store.DB, parallel int, self remotecmd.SelfMatch, more ...func(*Options)) *Service {
	t.Helper()
	if db == nil {
		db = storetest.Open(t, Schema())
	}
	o := Options{DB: db, Jobs: jobsFor(t, db), Records: hw, Passwords: hw, Keys: hw, HostTrust: hw, Resolver: hw, Dialer: hw,
		Switches: hw, Quotas: hw, StepUp: &principaltest.StepUp{}, Detach: true, MaxParallelHosts: parallel, Self: self}
	for _, f := range more {
		f(&o)
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
	})
	return s
}

// startRun reviews and dispatches a runbook on the hosts.
func startRun(t *testing.T, s *Service, book string, hosts ...string) Run {
	t.Helper()
	b, err := s.SaveRunbook(t.Context(), owner, []byte(book))
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.Freeze(t.Context(), owner, b.ID, hosts, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.dispatch(t.Context(), job{userID: owner, sessionID: "s", frozen: f})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func finished(t *testing.T, s *Service, id string, within time.Duration) Run {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if r, err := s.Run(t.Context(), owner, id); err == nil && terminal(r.Status) {
			waitNoRun(t, s)
			r, _ = s.Run(t.Context(), owner, id)
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("run %s did not finish", id)
	return Run{}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func openJobCount(t *testing.T, s *Service) int {
	t.Helper()
	rows, err := s.openJobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

func runbookJSON(name string, stopOnError bool, steps ...string) string {
	var parts []string
	for i, s := range steps {
		parts = append(parts, fmt.Sprintf(`{"name":"s%d","command":%q,"timeout":60}`, i, s))
	}
	return fmt.Sprintf(`{"name":%q,"stop_on_error":%v,"steps":[%s]}`, name, stopOnError, strings.Join(parts, ","))
}

func waitNoRun(t *testing.T, s *Service) {
	t.Helper()
	waitFor(t, "the end of the run", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.active) == 0
	})
}
