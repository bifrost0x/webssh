package automation

import (
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

func (c *clock) add(d time.Duration) { c.set(c.now().Add(d)) }

func (hw *hostWorld) dialCount() int {
	hw.mu.Lock()
	defer hw.mu.Unlock()
	return hw.dials
}

// A collection whose sign-in the host refuses is not repeated every pass:
// it waits ten minutes, then twice as long after each further refusal.
// The refusal is audited once, and Runs shows the host as needing
// attention until a collection works.
func TestReconcileBacksOffAfterARefusedSignIn(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "sleep 1; echo done")
	hw.mu.Lock()
	hw.refuse = fault.New(fault.AuthFailed, "")
	hw.mu.Unlock()
	c := &clock{t: time.Now()}
	log := &auditLog{}
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Now, o.Audit = c.now, log })
	base := hw.dialCount()
	attempts := func() int { return hw.dialCount() - base }
	for range 5 {
		if n := s2.Reconcile(t.Context()); n != 1 {
			t.Fatalf("%d open jobs, want 1", n)
		}
	}
	if attempts() != 1 {
		t.Fatalf("%d sign-ins in five passes after a refusal, want 1", attempts())
	}
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil || got.Targets[0].Attention != "authentication_failed" ||
		!strings.Contains(string(got.Value()), `"collection_attention":"authentication_failed"`) {
		t.Fatalf("run without the attention: %+v %v", got.Targets[0], err)
	}
	if strings.Contains(string(ExportJSON(got)), "collection_attention") {
		t.Fatal("the export carries the momentary attention")
	}
	// Ten minutes later one more attempt, then twenty minutes of quiet.
	c.add(10*time.Minute + time.Second)
	s2.Reconcile(t.Context())
	s2.Reconcile(t.Context())
	c.add(19 * time.Minute)
	s2.Reconcile(t.Context())
	if attempts() != 2 {
		t.Fatalf("%d sign-ins, want 2", attempts())
	}
	c.add(2 * time.Minute)
	s2.Reconcile(t.Context())
	if attempts() != 3 {
		t.Fatalf("%d sign-ins, want 3", attempts())
	}
	n := 0
	log.mu.Lock()
	for _, e := range log.events {
		if e == "AUTOMATION_JOB_COLLECTION_REFUSED" {
			n++
		}
	}
	log.mu.Unlock()
	if n != 1 {
		t.Fatalf("refusal audited %d times, want once", n)
	}
	// The sign-in works again: the next due pass collects the job.
	hw.mu.Lock()
	hw.refuse = nil
	hw.mu.Unlock()
	c.add(time.Hour)
	reconcileAll(t, s2)
	got, err = s2.Run(t.Context(), owner, r.ID)
	if st := got.Targets[0].Steps[0]; err != nil || st.Status != StatusSucceeded || st.Stdout != "done\n" || got.Targets[0].Attention != "" {
		t.Fatalf("after the sign-in works again: %+v %v", got.Targets[0], err)
	}
}

// A network failure is not a refusal: the next pass tries again.
func TestReconcileRetriesANetworkFailure(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	stopWithJob(t, hw, s1, "sleep 1")
	hw.mu.Lock()
	hw.refuse = fault.New(fault.Unreachable, "")
	hw.mu.Unlock()
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	base := hw.dialCount()
	s2.Reconcile(t.Context())
	s2.Reconcile(t.Context())
	if n := hw.dialCount() - base; n != 2 {
		t.Fatalf("%d sign-ins in two passes, want 2", n)
	}
}

// During a run, a lost connection is opened again until the step's
// outcome is in; a refused sign-in is not repeated.
func TestLiveRedialStopsAtARefusal(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := startRun(t, s, runbookJSON("Drop", true, "sleep 2; echo end"), "h1")
	waitFor(t, "the job", func() bool { return len(hw.jobDirs("h1.test")) == 1 })
	time.Sleep(300 * time.Millisecond)
	hw.setDown(true)
	hw.mu.Lock()
	hw.refuse = fault.New(fault.HostKeyChanged, "")
	hw.mu.Unlock()
	hw.setDown(false)
	base := hw.dialCount()
	got := finished(t, s, r.ID, 20*time.Second)
	if st := got.Targets[0].Steps[0]; st.Status != StatusUnknown || hw.dialCount()-base != 1 {
		t.Fatalf("after a refused redial: %+v with %d sign-ins", st, hw.dialCount()-base)
	}
	got, _ = s.Run(t.Context(), owner, r.ID)
	if got.Targets[0].Attention != "host_key_changed" {
		t.Fatalf("attention %q", got.Targets[0].Attention)
	}
}

// A Stop does not wait out the pause after a refused sign-in: once the
// user fixed the password or host key, the stop reaches the host at once.
// A stop right after a refusal waits blockStopFloor, so repeated clicks do
// not turn into a sign-in each. Until the stop arrives the run says so and
// cannot be deleted.
func TestStopBringsTheCollectionAfterARefusalForward(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "trap '' TERM; sleep 30")
	hw.mu.Lock()
	hw.refuse = fault.New(fault.AuthFailed, "")
	hw.mu.Unlock()
	c := &clock{t: time.Now()}
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Now = c.now })
	base := hw.dialCount()
	attempts := func() int { return hw.dialCount() - base }
	s2.Reconcile(t.Context())
	if attempts() != 1 {
		t.Fatalf("%d sign-ins, want 1", attempts())
	}
	if err := s2.Cancel(t.Context(), owner, r.ID, true); err != nil {
		t.Fatal(err)
	}
	s2.Reconcile(t.Context())
	if attempts() != 1 {
		t.Fatalf("a stop right after the refusal signed in again: %d", attempts())
	}
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil || got.Stoppable || !got.Stopping || !strings.Contains(string(got.Value()), `"stopping":true`) {
		t.Fatalf("stopped run not answered as stopping: %v %s", err, got.Value())
	}
	if strings.Contains(string(ExportJSON(got)), "stopping") {
		t.Fatal("the export carries the momentary stop")
	}
	if _, err := s2.DeleteRuns(t.Context(), owner, []string{r.ID}); err == nil {
		t.Fatal("a run whose stop has not reached the host was deleted")
	}
	// The password is fixed; a minute later Stop again tries at once,
	// long before the ten-minute pause is over.
	hw.mu.Lock()
	hw.refuse = nil
	hw.mu.Unlock()
	c.add(blockStopFloor + time.Second)
	if err := s2.Cancel(t.Context(), owner, r.ID, true); err != nil {
		t.Fatal(err)
	}
	reconcileAll(t, s2)
	got, err = s2.Run(t.Context(), owner, r.ID)
	if st := got.Targets[0].Steps[0]; err != nil || st.Status != StatusCancelled || got.Stopping || got.Targets[0].Attention != "" {
		t.Fatalf("after the stop: %+v %v", got.Targets[0], err)
	}
}
