package jobs

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bifrost0x/webssh/internal/store/storetest"
)

// A run that was claimed and never ended (a crash) is not repeated.
// Waiting on-demand runs of an earlier release stay stored as they are
// and do not run.
func TestRestartRunsAtMostOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		now := time.Now()
		st.recs["copy"] = Record{Name: "copy", LastRun: now.Add(-time.Minute), Running: 1, Pending: 2}
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "copy", Spec{Every: time.Hour}, c.fn)
		r.Start(t.Context())
		synctest.Wait()
		if c.runs.Load() != 0 {
			t.Fatalf("%d runs after the restart", c.runs.Load())
		}
		if rec := st.get("copy"); rec.Running != 0 || rec.Pending != 2 || !rec.LastErr {
			t.Fatalf("stored %+v", rec)
		}
		shutdown(t, r)
	})
}

func TestInterruptedRunIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		st.recs["scan"] = Record{Name: "scan", LastRun: time.Now().Add(-time.Hour), Running: 1}
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "scan", Spec{Every: 2 * time.Hour}, c.fn)
		r.Start(t.Context())
		synctest.Wait()
		if c.runs.Load() != 0 || !info(t, r, "scan").LastErr {
			t.Fatalf("runs %d, info %+v", c.runs.Load(), info(t, r, "scan"))
		}
		if rec := st.get("scan"); rec.Running != 0 || !rec.LastErr {
			t.Fatalf("stored %+v", rec)
		}
		shutdown(t, r)
	})
}

// Periodic jobs continue from the stored last run: a weekly job does not
// run at every start, and a run missed while the process was down runs
// once.
func TestRestartKeepsTheSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		now := time.Now()
		st.recs["weekly"] = Record{Name: "weekly", LastRun: now.Add(-2 * 24 * time.Hour), LastEnd: now.Add(-2 * 24 * time.Hour)}
		st.recs["hourly"] = Record{Name: "hourly", LastRun: now.Add(-5 * time.Hour), LastEnd: now.Add(-5 * time.Hour)}
		r := New(Options{Store: st})
		var weekly, hourly counter
		mustRegister(t, r, "weekly", Spec{Every: 7 * 24 * time.Hour}, weekly.fn)
		mustRegister(t, r, "hourly", Spec{Every: time.Hour}, hourly.fn)
		r.Start(t.Context())
		synctest.Wait()
		if weekly.runs.Load() != 0 || hourly.runs.Load() != 1 {
			t.Fatalf("at start: weekly %d, hourly %d", weekly.runs.Load(), hourly.runs.Load())
		}
		if next := info(t, r, "weekly").NextRun; !next.Equal(now.Add(5 * 24 * time.Hour)) {
			t.Fatalf("weekly next %s", next)
		}
		time.Sleep(4*time.Hour + time.Minute)
		synctest.Wait()
		if hourly.runs.Load() != 5 {
			t.Fatalf("after 4 h: hourly %d", hourly.runs.Load())
		}
		shutdown(t, r)
	})
}

// A run whose claim cannot be written does not start.
func TestUnrecordedRunDoesNotStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "job", Spec{Every: time.Minute}, c.fn)
		r.Start(t.Context())
		st.fail.Store(true)
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if c.runs.Load() != 0 || !info(t, r, "job").LastErr {
			t.Fatalf("ran %d times without a recorded start", c.runs.Load())
		}
		st.fail.Store(false)
		time.Sleep(time.Minute)
		synctest.Wait()
		if c.runs.Load() != 1 {
			t.Fatalf("runs after recovery %d", c.runs.Load())
		}
		shutdown(t, r)
	})
}

func TestUnreadableStateKeepsJobsStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		st.failLd = true
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "job", Spec{Every: time.Minute}, c.fn)
		r.Start(t.Context())
		time.Sleep(time.Hour)
		synctest.Wait()
		if c.runs.Load() != 0 {
			t.Fatal("ran without its state")
		}
		shutdown(t, r)
	})
}

func TestDBStoreRoundTrip(t *testing.T) {
	t.Parallel()
	db := storetest.Open(t, Schema())
	s := DBStore{DB: db}
	ctx := t.Context()
	at := time.Date(2026, 11, 27, 10, 0, 0, 123456000, time.UTC)
	want := []Record{
		{Name: "a", LastRun: at, LastEnd: at.Add(time.Second), LastErr: true, Pending: 3, Running: 1},
		{Name: "b"},
	}
	for _, r := range want {
		if err := s.Save(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	want[0].Pending = 0
	if err := s.Save(ctx, want[0]); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("loaded %+v, want %+v", got, want)
	}
	if err := s.Save(ctx, Record{Name: "c", Pending: -1}); err == nil {
		t.Fatal("negative count saved")
	}
	if err := s.Save(ctx, Record{Name: ""}); err == nil {
		t.Fatal("empty name saved")
	}
}

// A run that did not end within the shutdown grace counts as
// interrupted for the next registry on the same database; it is not
// repeated.
func TestDBStoreAcrossRegistries(t *testing.T) {
	t.Parallel()
	db := storetest.Open(t, Schema())
	block := make(chan struct{})
	defer close(block)
	first := New(Options{Store: DBStore{DB: db}, Grace: 10 * time.Millisecond})
	mustRegister(t, first, "copy", Spec{Every: time.Second}, func(context.Context) error {
		<-block
		return nil
	})
	first.Start(t.Context())
	deadline := time.Now().Add(10 * time.Second)
	for info(t, first, "copy").Runs != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if err := first.Shutdown(t.Context()); !errors.Is(err, ErrNotStopped) {
		t.Fatalf("shutdown with a stuck run: %v", err)
	}
	second := New(Options{Store: DBStore{DB: db}})
	var c counter
	mustRegister(t, second, "copy", Spec{Every: time.Hour}, c.fn)
	second.Start(t.Context())
	if i := info(t, second, "copy"); !i.LastErr || i.Runs != 0 {
		t.Fatalf("after the restart: %+v", i)
	}
	shutdown(t, second)
	stored, err := (DBStore{DB: db}).Load(t.Context())
	if err != nil || len(stored) != 1 || stored[0].Running != 0 || !stored[0].LastErr || c.runs.Load() != 0 {
		t.Fatalf("stored %+v, %v; runs %d", stored, err, c.runs.Load())
	}
}

// A last run stored while the clock was ahead (corrected later by NTP, a
// data directory restored from another machine, a VM snapshot) counts
// from now: the job must not wait until the clock catches up.
func TestStoredRunInTheFutureDoesNotStallTheJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		ahead := time.Now().Add(30 * 24 * time.Hour)
		st.recs["automation.schedules"] = Record{Name: "automation.schedules", LastRun: ahead, LastEnd: ahead}
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "automation.schedules", Spec{Every: 5 * time.Second}, c.fn)
		r.Start(t.Context())
		if next := info(t, r, "automation.schedules").NextRun; next.After(time.Now().Add(5 * time.Second)) {
			t.Errorf("next run %s, want within one interval", next)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		runs := c.runs.Load()
		shutdown(t, r)
		if runs == 0 {
			t.Fatal("no run within a minute")
		}
	})
}

// An in-memory job runs on its interval without writing its state, and
// the list still shows its last and next run.
func TestInMemoryJobWritesNoRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "tick", Spec{Every: 5 * time.Second, InMemory: true}, c.fn)
		r.Start(t.Context())
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if c.runs.Load() != 12 {
			t.Fatalf("%d runs in a minute", c.runs.Load())
		}
		if n := st.saves.Load(); n != 0 {
			t.Fatalf("%d writes of the job state", n)
		}
		if i := info(t, r, "tick"); i.LastRun.IsZero() || i.NextRun.IsZero() || i.LastErr {
			t.Fatalf("info %+v", i)
		}
		shutdown(t, r)
		if n := st.saves.Load(); n != 0 {
			t.Fatalf("%d writes at shutdown", n)
		}
	})
}

// A record stored for the job by an earlier release, also one left as
// running by a crash, is ignored and left as it is: no interrupted run
// is reported, and the job runs on its interval from the start.
func TestInMemoryJobIgnoresItsStoredRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newMemStore()
		old := Record{Name: "tick", LastRun: time.Now().Add(-time.Minute), Running: 1}
		st.recs["tick"] = old
		r := New(Options{Store: st})
		var c counter
		mustRegister(t, r, "tick", Spec{Every: 5 * time.Second, InMemory: true}, c.fn)
		r.Start(t.Context())
		synctest.Wait()
		if i := info(t, r, "tick"); i.LastErr || !i.LastRun.IsZero() {
			t.Fatalf("after the start: %+v", i)
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if c.runs.Load() != 1 {
			t.Fatalf("%d runs after one interval", c.runs.Load())
		}
		shutdown(t, r)
		if n, rec := st.saves.Load(), st.get("tick"); n != 0 || rec != old {
			t.Fatalf("%d writes, stored %+v", n, rec)
		}
	})
}
