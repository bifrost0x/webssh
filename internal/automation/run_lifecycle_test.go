package automation

import (
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// A run with a step still open on its host (after a restart) is not
// deleted: deleted, the step would run on unseen and could no longer be
// stopped. Delete finished runs leaves it out. Once the step is collected
// the run can be deleted.
func TestRunWithAStepOnItsHostIsNotDeleted(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "sleep 1")
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	if _, err := s2.DeleteRuns(t.Context(), owner, []string{r.ID}); Code(err) != "run_active" || HTTPStatus(Code(err)) != 409 {
		t.Fatalf("delete of a run with a step on its host: %v", err)
	}
	if n, err := s2.DeleteRuns(t.Context(), owner, nil); err != nil || n != 0 {
		t.Fatalf("delete finished runs removed %d: %v", n, err)
	}
	if _, err := s2.Run(t.Context(), owner, r.ID); err != nil {
		t.Fatalf("the run is gone: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	reconcileAll(t, s2)
	if n, err := s2.DeleteRuns(t.Context(), owner, []string{r.ID}); err != nil || n != 1 {
		t.Fatalf("delete after the collection: %d %v", n, err)
	}
}

// Stop on a run that ended, with nothing left on a host, is refused and
// changes nothing.
func TestCancelOfAnEndedRunIsRefused(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	log := &auditLog{}
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Audit = log })
	r := finished(t, s, startRun(t, s, runbookJSON("Done", true, "true"), "h1").ID, 30*time.Second)
	err := s.Cancel(t.Context(), owner, r.ID, false)
	if Code(err) != "not_running" || HTTPStatus(Code(err)) != 409 {
		t.Fatalf("cancel of an ended run: %v", err)
	}
	if log.has("AUTOMATION_JOB_CANCEL_REQUESTED") {
		t.Fatal("a cancel of an ended run was recorded")
	}
	got, err := s.Run(t.Context(), owner, r.ID)
	if err != nil || got.Status != StatusSucceeded {
		t.Fatalf("the ended run changed: %+v %v", got, err)
	}
	if err := s.Cancel(t.Context(), owner, "no-such-run", false); Code(err) != "not_found" {
		t.Fatalf("cancel of an unknown run: %v", err)
	}
}
