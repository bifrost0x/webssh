package automation

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
)

// oneSession is a quota of one SSH session. A refused attempt runs
// onBusy first, as another host that gives its session back at that very
// moment.
type oneSession struct {
	mu     sync.Mutex
	held   bool
	onBusy func()
}

func (q *oneSession) Reserve(context.Context, string, int64, int64) (func(), error) {
	q.mu.Lock()
	if q.held {
		f := q.onBusy
		q.onBusy = nil
		q.mu.Unlock()
		if f != nil {
			f()
		}
		return nil, fault.New(fault.Busy, "ssh_session quota exceeded")
	}
	q.held = true
	q.mu.Unlock()
	return func() {
		q.mu.Lock()
		q.held = false
		q.mu.Unlock()
	}, nil
}

// A session given back between a refused reservation and the look at the
// run's own sessions is not missed: the host tries again instead of
// failing on a quota a sequential run would not hit.
func TestReserveSessionRetriesAfterARelease(t *testing.T) {
	t.Parallel()
	q := &oneSession{}
	rs := &runState{s: &Service{o: Options{Quotas: q}}, j: job{userID: owner}, changed: make(chan struct{})}
	first, err := rs.reserveSession(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	q.onBusy = first
	q.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	second, err := rs.reserveSession(ctx, nil)
	if err != nil {
		t.Fatalf("second host failed on the quota: %v", err)
	}
	second()
}

// stopWithJob starts a run whose first step is still running on the host
// when WebSSH shuts down.
func stopWithJob(t *testing.T, hw *hostWorld, s *Service, steps ...string) Run {
	t.Helper()
	r := startRun(t, s, runbookJSON("Restart", true, steps...), "h1")
	waitFor(t, "the job", func() bool {
		d := hw.jobDirs("h1.test")
		if len(d) != 1 {
			return false
		}
		pid, _ := os.ReadFile(filepath.Join(d[0], "cpid"))
		return len(pid) > 0
	})
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	return r
}

func reconcileAll(t *testing.T, s *Service) {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for s.Reconcile(t.Context()) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("jobs still open")
		}
	}
}

// After a restart the user can still stop a run whose step goes on on
// the host: the next collection ends the step before it collects it.
func TestCancelAfterARestartEndsTheRemoteWork(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	marker := filepath.Join(hw.home("h1.test"), "after")
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	began := time.Now()
	r := stopWithJob(t, hw, s1, "sleep 8; touch "+marker, "echo never")
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	if err := s2.Cancel(t.Context(), owner, r.ID, true); err != nil {
		t.Fatal(err)
	}
	reconcileAll(t, s2)
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	st := got.Targets[0].Steps
	if st[0].Status != StatusCancelled || st[0].Reason == nil || *st[0].Reason != "cancelled" || !st[0].Recovered ||
		st[1].Status != StatusSkipped || got.Status != StatusCancelled {
		t.Fatalf("run stopped after the restart: %+v", got)
	}
	time.Sleep(time.Until(began.Add(10 * time.Second)))
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the step went on after the cancel")
	}
	if openJobCount(t, s2) != 0 || len(hw.jobDirs("h1.test")) != 0 {
		t.Fatal("job left behind")
	}
}

// Only a run with a step that may still run on its host offers Stop, and
// a repeated stop changes nothing: no second audit event and no second
// collection pass for every user.
func TestRepeatedCancelAfterARestartIsANoOp(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "trap '' TERM; sleep 6")
	log := &auditLog{}
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Audit = log })
	stoppable := func() bool {
		t.Helper()
		got, err := s2.Run(t.Context(), owner, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		v := string(got.Value())
		if got.Stoppable != strings.Contains(v, `"stoppable":true`) || strings.Contains(string(ExportJSON(got)), "stoppable") {
			t.Fatalf("stoppable %v not answered as such: %s", got.Stoppable, v)
		}
		return got.Stoppable
	}
	if !stoppable() {
		t.Fatal("a run with a step on its host does not offer Stop")
	}
	count := func() int {
		log.mu.Lock()
		defer log.mu.Unlock()
		n := 0
		for _, e := range log.events {
			if e == "AUTOMATION_JOB_CANCEL_REQUESTED" {
				n++
			}
		}
		return n
	}
	for range 5 {
		if err := s2.Cancel(t.Context(), owner, r.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(); n != 1 {
		t.Fatalf("%d cancel requests audited, want 1", n)
	}
	if stoppable() {
		t.Fatal("a stopped run still offers Stop")
	}
	reconcileAll(t, s2)
	if stoppable() || openJobCount(t, s2) != 0 {
		t.Fatal("job left behind")
	}
}

// The stop of a job is recorded before it is sent: a cancel that does not
// reach the host is completed by the collection.
func TestCancelIsRecordedBeforeItIsSent(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	var (
		mu      sync.Mutex
		flagged = -1
	)
	hw.onExec = func(program []byte) {
		if !bytes.Contains(program, []byte("# cancel: end a job the user stopped")) {
			return
		}
		rows, err := s.openJobs(context.Background())
		mu.Lock()
		defer mu.Unlock()
		if err == nil && len(rows) == 1 && rows[0].Cancel {
			flagged = 1
		} else {
			flagged = 0
		}
	}
	r := startRun(t, s, runbookJSON("Long", true, "sleep 30"), "h1")
	waitFor(t, "the job", func() bool { return len(hw.jobDirs("h1.test")) == 1 })
	time.Sleep(300 * time.Millisecond)
	if err := s.Cancel(t.Context(), owner, r.ID, true); err != nil {
		t.Fatal(err)
	}
	finished(t, s, r.ID, 30*time.Second)
	mu.Lock()
	defer mu.Unlock()
	if flagged != 1 {
		t.Fatalf("cancel sent before it was recorded (%d)", flagged)
	}
}

// A revoked sign-in stops the run and with it the work on the host.
func TestRevocationEndsTheRemoteWork(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := startRun(t, s, runbookJSON("Long", true, "sleep 30"), "h1")
	waitFor(t, "the job", func() bool { return len(hw.jobDirs("h1.test")) == 1 })
	time.Sleep(300 * time.Millisecond)
	s.Revoked(principal.Revocation{UserID: owner, SessionID: "s", Reason: principal.ReasonLogout})
	got := finished(t, s, r.ID, 30*time.Second)
	if st := got.Targets[0].Steps[0]; st.Status != StatusCancelled || st.ExitCode == nil {
		t.Fatalf("run after the revocation: %+v", got)
	}
	if len(hw.jobDirs("h1.test")) != 0 || openJobCount(t, s) != 0 {
		t.Fatal("job left behind")
	}
}

// A job not collected within a day is given up; its directory, which
// holds the step's output, is removed from the host.
func TestReconcileGivesUpAfterADay(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	stopWithJob(t, hw, s1, "sleep 1; echo secret-output")
	later := func(o *Options) { o.Now = func() time.Time { return time.Now().Add(recoverFor + time.Hour) } }
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, later)
	time.Sleep(1500 * time.Millisecond)
	if n := s2.Reconcile(t.Context()); n != 0 || openJobCount(t, s2) != 0 {
		t.Fatalf("expired job still open: %d", n)
	}
	if d := hw.jobDirs("h1.test"); len(d) != 0 {
		t.Fatalf("expired job left on the host: %v", d)
	}
}

// The collection signs in only to the endpoint the run used.
func TestReconcileRefusesAChangedEndpoint(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	stopWithJob(t, hw, s1, "sleep 1")
	hw.mu.Lock()
	hw.profiles[0] = strings.Replace(hw.profiles[0], `"host":"h1.test"`, `"host":"h9.test"`, 1)
	dials := hw.dials
	hw.mu.Unlock()
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	if n := s2.Reconcile(t.Context()); n != 1 || openJobCount(t, s2) != 1 {
		t.Fatalf("open jobs after a changed endpoint: %d", n)
	}
	hw.mu.Lock()
	defer hw.mu.Unlock()
	if hw.dials != dials {
		t.Fatal("signed in to a changed endpoint")
	}
}

type lockedAccounts struct {
	missing     bool
	incarnation string
}

func (a lockedAccounts) ScheduleAccount(context.Context, int64) (AccountBinding, error) {
	if a.missing {
		return AccountBinding{}, fault.New(fault.NotFound, "")
	}
	return AccountBinding{Locked: true, Incarnation: a.incarnation}, nil
}

// Nobody signs in for a removed account, or for an account whose id now
// belongs to another one: its open jobs are given up.
func TestReconcileSkipsRemovedAccounts(t *testing.T) {
	t.Parallel()
	for _, a := range []lockedAccounts{{missing: true}, {incarnation: "later"}} {
		hw := newHostWorld(t, 1)
		s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
		stopWithJob(t, hw, s1, "sleep 1")
		hw.mu.Lock()
		dials := hw.dials
		hw.mu.Unlock()
		s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Accounts = a })
		if n := s2.Reconcile(t.Context()); n != 0 || openJobCount(t, s2) != 0 {
			t.Fatalf("%+v: open jobs: %d", a, n)
		}
		hw.mu.Lock()
		if hw.dials != dials {
			t.Fatalf("%+v: signed in", a)
		}
		hw.mu.Unlock()
	}
}

// The job of a locked account is ended on the host, as a stop would end
// it, and recorded as cancelled.
func TestReconcileEndsJobsOfLockedAccounts(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "sleep 30")
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Accounts = lockedAccounts{} })
	reconcileAll(t, s2)
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st := got.Targets[0].Steps[0]; st.Status != StatusCancelled || !st.Recovered {
		t.Fatalf("step of a locked account: %+v", st)
	}
	if len(hw.jobDirs("h1.test")) != 0 {
		t.Fatal("job left on the host")
	}
}

// slowSession is a quota of one SSH session whose first reservation
// takes its time after it got the session: another host's attempt in
// that moment is refused.
type slowSession struct {
	mu       sync.Mutex
	held     bool
	acquired chan struct{}
	gate     chan struct{}
}

func (q *slowSession) Reserve(context.Context, string, int64, int64) (func(), error) {
	q.mu.Lock()
	if q.held {
		q.mu.Unlock()
		return nil, fault.New(fault.Busy, "ssh_session quota exceeded")
	}
	q.held = true
	acquired := q.acquired
	q.acquired = nil
	q.mu.Unlock()
	if acquired != nil {
		close(acquired)
		<-q.gate
	}
	return func() {
		q.mu.Lock()
		q.held = false
		q.mu.Unlock()
	}, nil
}

// A host whose reservation is refused while another host of the run is
// still taking its session waits for that session instead of failing.
func TestReserveSessionWaitsForAnAttemptInFlight(t *testing.T) {
	t.Parallel()
	q := &slowSession{acquired: make(chan struct{}), gate: make(chan struct{})}
	acquired := q.acquired
	rs := &runState{s: &Service{o: Options{Quotas: q}}, j: job{userID: owner}, changed: make(chan struct{})}
	first := make(chan func(), 1)
	go func() {
		release, err := rs.reserveSession(t.Context(), nil)
		if err != nil {
			t.Error(err)
		}
		first <- release
	}()
	<-acquired
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	second := make(chan error, 1)
	go func() {
		release, err := rs.reserveSession(ctx, nil)
		if err == nil {
			release()
		}
		second <- err
	}()
	select {
	case err := <-second:
		t.Fatalf("second host gave up while the first took its session: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(q.gate)
	(<-first)()
	if err := <-second; err != nil {
		t.Fatalf("second host failed on the quota: %v", err)
	}
}

// The outcome is in the stored run record before the job, its only other
// copy, is removed from the host.
func TestCollectedStepIsStoredBeforeTheJobIsRemoved(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	var (
		mu     sync.Mutex
		stored []string
	)
	hw.onExec = func(program []byte) {
		if !bytes.Contains(program, []byte("# remove: delete the directory")) {
			return
		}
		var status string
		_ = s.o.DB.Read(context.Background(), func(tx *store.Tx) error {
			runs, err := readRuns(context.Background(), tx, owner)
			if err == nil && len(runs) == 1 {
				status = runs[0].run.Targets[0].Steps[0].Status
			}
			return err
		})
		mu.Lock()
		stored = append(stored, status)
		mu.Unlock()
	}
	finished(t, s, startRun(t, s, runbookJSON("Store", true, "echo done"), "h1").ID, 30*time.Second)
	mu.Lock()
	defer mu.Unlock()
	if len(stored) != 1 || stored[0] != StatusSucceeded {
		t.Fatalf("stored step status when the job was removed: %v", stored)
	}
}

// A step collected long after its end, because WebSSH was down, keeps the
// run time the host recorded, and the run ends with it, not at the time
// of the interruption.
func TestRecoveredStepKeepsItsRunTime(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	earlier := func(o *Options) { o.Now = func() time.Time { return time.Now().Add(-2 * time.Hour) } }
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{}, earlier)
	r := stopWithJob(t, hw, s1, "sleep 1; echo late")
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	time.Sleep(1500 * time.Millisecond)
	reconcileAll(t, s2)
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatalf("history after a late collection: %v", err)
	}
	st := got.Targets[0].Steps[0]
	d, err := strconv.ParseFloat(st.Duration, 64)
	if st.Status != StatusSucceeded || err != nil || d < 0.9 || d > 3 || !st.Recovered {
		t.Fatalf("late step: %+v", st)
	}
	// The run ends with the step: its start on the clock of WebSSH plus
	// the run time, not when it was collected two hours later.
	end, err := time.Parse("2006-01-02T15:04:05.999999-07:00", *got.FinishedAt)
	created, err2 := time.Parse("2006-01-02T15:04:05.999999-07:00", got.CreatedAt)
	if err != nil || err2 != nil || end.Before(created) || end.Sub(created) > time.Minute {
		t.Fatalf("finished_at %v (created %v) %v, want the end of the step", *got.FinishedAt, got.CreatedAt, err)
	}
}

// The clock of the host may be ahead: the end of a collected run is still
// on the clock of WebSSH, never in the future.
func TestRecoveredRunEndsOnTheClockOfWebSSH(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	real, err := exec.LookPath("date")
	if err != nil {
		t.Skip("no date")
	}
	// The host's date is a day ahead for the stamps of the runner.
	shim := "#!/bin/sh\nif [ \"$1\" = +%s.%N ]; then echo $(($(" + real + " +%s) + 86400)).25; else exec " + real + " \"$@\"; fi\n"
	if err := os.WriteFile(filepath.Join(hw.root, "bin", "date"), []byte(shim), 0o700); err != nil { // #nosec G306 -- test shim must be executable
		t.Fatal(err)
	}
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "sleep 1; echo late")
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	time.Sleep(1500 * time.Millisecond)
	reconcileAll(t, s2)
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil || got.FinishedAt == nil || got.Targets[0].Steps[0].Status != StatusSucceeded {
		t.Fatalf("collected run: %+v %v", got, err)
	}
	end, err := time.Parse("2006-01-02T15:04:05.999999-07:00", *got.FinishedAt)
	if err != nil || end.After(time.Now()) {
		t.Fatalf("finished_at %v is in the future", *got.FinishedAt)
	}
}
