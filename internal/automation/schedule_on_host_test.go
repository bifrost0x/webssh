package automation

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// A slot whose earlier run still has a step on a host is an overlap,
// although that run already reported back and released its claim (WebSSH
// restarted during a detached step). The slot after the step ended runs.
func TestScheduleSkipsSlotWhileAnEarlierStepIsOnHost(t *testing.T) {
	t.Parallel()
	e := newScheduleEnv(t)
	id := e.approve(t, "*/5 * * * *", "UTC")
	e.tickAt(t, time.Date(2026, 3, 1, 8, 35, 0, 0, time.UTC))
	runs := e.wf.runs()
	if len(runs) != 1 {
		t.Fatalf("dispatched %d runs, want 1", len(runs))
	}
	runs[0].Finish(t.Context(), StatusUnknown)
	e.wf.setOnHost(true, nil)
	e.tickAt(t, time.Date(2026, 3, 1, 8, 40, 0, 0, time.UTC))
	if got := e.one(t, id); len(e.wf.runs()) != 1 || jsonMember(got, "last_status") != StatusOverlap || !boolMember(got, "enabled") {
		t.Fatalf("slot with a step on a host: %d runs, schedule %s", len(e.wf.runs()), got)
	}
	e.wf.setOnHost(false, nil)
	e.tickAt(t, time.Date(2026, 3, 1, 8, 45, 0, 0, time.UTC))
	if n := len(e.wf.runs()); n != 2 {
		t.Fatalf("slot after the step ended: %d runs, want 2", n)
	}
}

// When it cannot be told whether a step is still on a host, the slot is
// not started; it stays due for the next tick.
func TestScheduleWaitsWhenTheHostStateIsUnreadable(t *testing.T) {
	t.Parallel()
	e := newScheduleEnv(t)
	id := e.approve(t, "*/5 * * * *", "UTC")
	e.wf.setOnHost(false, errors.New("jobs database locked"))
	e.tickAt(t, time.Date(2026, 3, 1, 8, 35, 0, 0, time.UTC))
	if n := len(e.wf.runs()); n != 0 {
		t.Fatalf("dispatched %d runs without knowing the host state", n)
	}
	e.wf.setOnHost(false, nil)
	e.tickAt(t, time.Date(2026, 3, 1, 8, 35, 5, 0, time.UTC))
	if n := len(e.wf.runs()); n != 1 {
		t.Fatalf("slot not started once the state was readable: %d runs (%s)", n, e.one(t, id))
	}
}

// lockedBuffer is a log sink that the race detector accepts.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

// A slot that waits because the host state is unreadable logs one
// warning per schedule and quarter hour, and again once the condition
// returns after it was readable.
func TestScheduleWarnsOnceWhileTheHostStateIsUnreadable(t *testing.T) {
	t.Parallel()
	e := newScheduleEnv(t)
	logs := &lockedBuffer{}
	e.s.o.Logger = slog.New(slog.NewTextHandler(logs, nil))
	id := e.approve(t, "*/5 * * * *", "UTC")
	const line = "state of its earlier steps cannot be read"
	unreadable := errors.New("jobs database locked")
	at := func(h, m, sec int) time.Time { return time.Date(2026, 3, 1, h, m, sec, 0, time.UTC) }
	e.wf.setOnHost(false, unreadable)
	for _, sec := range []int{0, 5, 10} {
		e.tickAt(t, at(8, 35, sec))
	}
	if n := logs.count(line); n != 1 || logs.count("schedule_id="+id) != 1 {
		t.Fatalf("%d warnings for one waiting slot, want 1 with the schedule id:\n%s", n, logs.b.String())
	}
	// The slot is missed after a minute; the next one waits again within
	// the quarter hour and stays quiet.
	e.tickAt(t, at(8, 36, 0))
	e.tickAt(t, at(8, 40, 0))
	if n := logs.count(line); n != 1 {
		t.Fatalf("%d warnings within a quarter hour, want 1", n)
	}
	e.tickAt(t, at(8, 50, 0))
	e.tickAt(t, at(8, 55, 0))
	if n := logs.count(line); n != 2 {
		t.Fatalf("%d warnings after a quarter hour, want 2", n)
	}
	e.wf.setOnHost(true, nil)
	e.tickAt(t, at(8, 55, 5))
	e.wf.setOnHost(false, unreadable)
	e.tickAt(t, at(9, 0, 0))
	if n := logs.count(line); n != 3 {
		t.Fatalf("%d warnings after the state was readable in between, want 3", n)
	}
}

// The run side reports a detached step of a scheduled run as on its host
// across a restart of WebSSH, until the step is collected, and only for
// the schedule the run belongs to.
func TestScheduledStepStaysOnHostAcrossARestart(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	b, err := s1.SaveRunbook(t.Context(), owner, []byte(runbookJSON("Upgrade", true, "sleep 3; echo done")))
	if err != nil {
		t.Fatal(err)
	}
	f, err := s1.Freeze(t.Context(), owner, b.ID, []string{"h1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan string, 1)
	sc := Scheduled{UserID: owner, ScheduleID: "sched-1", ClaimID: "claim-1", Reviewed: f,
		Finish: func(_ context.Context, status string) error { finished <- status; return nil }}
	if _, err := s1.StartScheduled(t.Context(), sc); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the job", func() bool { return len(hw.jobDirs("h1.test")) == 1 })
	if err := s1.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-finished
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	wf := s2.Workflows()
	if on, err := wf.OnHost(t.Context(), owner, "sched-1"); err != nil || !on {
		t.Fatalf("step of the schedule on its host after a restart: %v, %v", on, err)
	}
	if on, err := wf.OnHost(t.Context(), owner, "sched-2"); err != nil || on {
		t.Fatalf("another schedule reported on host: %v, %v", on, err)
	}
	if on, err := wf.OnHost(t.Context(), owner+1, "sched-1"); err != nil || on {
		t.Fatalf("another account reported on host: %v, %v", on, err)
	}
	reconcileAll(t, s2)
	if on, err := wf.OnHost(t.Context(), owner, "sched-1"); err != nil || on {
		t.Fatalf("collected step still reported on host: %v, %v", on, err)
	}
}
