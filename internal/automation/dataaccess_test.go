package automation

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// fakeAccess is accounts.Gate as the runs see it.
type fakeAccess struct {
	mu      sync.Mutex
	active  int
	refuse  error
	release func()        // runs on every release, before the count drops
	left    chan struct{} // notified on every release, after the count dropped
}

func (f *fakeAccess) Enter(int64) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse != nil {
		return nil, f.refuse
	}
	f.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			f.mu.Lock()
			hook := f.release
			f.mu.Unlock()
			if hook != nil {
				hook()
			}
			f.mu.Lock()
			f.active--
			left := f.left
			f.mu.Unlock()
			if left != nil {
				left <- struct{}{}
			}
		})
	}, nil
}

func (f *fakeAccess) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

// A run holds the account's data access from its dispatch until its
// outcome is stored, and a lock or deletion of the account stops it even
// when a schedule started it: the deletion that waits for the admission
// finds the final record in place and nothing is written after it.
func TestRunHoldsDataAccessUntilItsOutcomeIsStored(t *testing.T) {
	w := newWorld()
	svc, _ := newService(t, w)
	access := &fakeAccess{left: make(chan struct{}, 1)}
	svc.o.DataAccess = access
	ctx := t.Context()
	b, err := svc.SaveRunbook(ctx, owner, jsontext.Value(`{"name":"W","steps":[{"name":"a","command":"wait","timeout":60}]}`))
	if err != nil {
		t.Fatal(err)
	}
	wf := svc.Workflows()
	snap, err := wf.Review(ctx, principal.Principal{UserID: owner, SessionID: "s"}, jsontext.Value(`{"runbook_id":"`+b.ID+`","profile_ids":["p1"]}`))
	if err != nil {
		t.Fatal(err)
	}
	stored := make(chan []Run, 1)
	access.mu.Lock()
	access.release = func() {
		runs, _ := svc.History(context.Background(), owner)
		stored <- runs
	}
	access.mu.Unlock()
	finished := make(chan string, 1)
	run := ScheduledRun{UserID: owner, ScheduleID: "sch", ClaimID: "claim-1", Snapshot: snap,
		Check:  func(context.Context) error { return nil },
		Finish: func(_ context.Context, status string) { finished <- status }}
	if err := wf.StartScheduled(ctx, run); err != nil {
		t.Fatal(err)
	}
	waitScript(t, w)
	if n := access.count(); n != 1 {
		t.Fatalf("a running run holds %d admissions", n)
	}
	// A sign-out of some session leaves the scheduled run alone.
	svc.Revoked(principal.Revocation{UserID: owner, SessionID: "s", Reason: principal.ReasonLogout})
	select {
	case <-finished:
		t.Fatal("a sign-out stopped the scheduled run")
	case <-time.After(100 * time.Millisecond):
	}
	// The lock that starts a deletion stops it.
	svc.Revoked(principal.Revocation{UserID: owner, SessionID: "s2", Reason: principal.ReasonAccountLocked})
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("the lock did not stop the scheduled run")
	}
	select {
	case runs := <-stored:
		if len(runs) != 1 || !runs[0].Finished {
			t.Fatalf("the admission ended before the outcome was stored: %+v", runs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the admission was not released")
	}
	// The hook above runs inside the release, before the count drops.
	select {
	case <-access.left:
	case <-time.After(10 * time.Second):
		t.Fatal("the release did not complete")
	}
	waitQuota(t, w)
	if n := access.count(); n != 0 {
		t.Fatalf("%d admissions left after the run", n)
	}

	// An account that is being deleted starts nothing and stores nothing.
	access.mu.Lock()
	access.release = nil
	access.left = nil
	access.refuse = fault.New(fault.Unavailable, "")
	access.mu.Unlock()
	run.ClaimID = "claim-2"
	err = wf.StartScheduled(ctx, run)
	var nd *NotDispatchedError
	if !errors.As(err, &nd) || nd.Code != fault.Unavailable {
		t.Fatalf("dispatch for a retired account: %v", err)
	}
	runs, err := svc.History(ctx, owner)
	if err != nil || len(runs) != 1 {
		t.Fatalf("a refused run was stored: %d %v", len(runs), err)
	}
	waitQuota(t, w)
}

// An account-wide revocation without a session (a lock of an account
// that has none) stops a run started by hand as well.
func TestAccountRevocationStopsManualRun(t *testing.T) {
	t.Parallel()
	w := newWorld()
	c := newClient(t, w)
	id := c.saveBook(`{"name":"W","steps":[{"name":"a","command":"wait","timeout":60}]}`)
	_, review := c.preview(id, "p1")
	_, out := c.start(review["intent"].(string), "1")
	waitScript(t, w)
	c.svc.Revoked(principal.Revocation{UserID: owner, Reason: principal.ReasonAccountLocked})
	if run := c.waitRun(out["run"].(map[string]any)["id"].(string)); run["status"] != "unknown" {
		t.Fatalf("run after the account revocation: %v", run)
	}
}
