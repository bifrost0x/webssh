package jobs

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestEveryRunsAfterThePreviousRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{})
		var c counter
		mustRegister(t, r, "sweep", Spec{Every: time.Minute}, c.fn)
		r.Start(t.Context())
		time.Sleep(59 * time.Second)
		synctest.Wait()
		if c.runs.Load() != 0 {
			t.Fatal("ran before its interval")
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if n := c.runs.Load(); n != 10 {
			t.Fatalf("%d runs in ten minutes", n)
		}
		if i := info(t, r, "sweep"); i.State != Idle || i.NextRun.IsZero() || i.LastRun.IsZero() {
			t.Fatalf("info %+v", i)
		}
		shutdown(t, r)
		if i := info(t, r, "sweep"); i.State != Stopped {
			t.Fatalf("state after shutdown %s", i.State)
		}
	})
}

// A run that outlasts the interval delays the next one: a job never runs
// twice at once, and the interval counts from the end of the run.
func TestOneRunAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{})
		c := counter{block: make(chan struct{})}
		mustRegister(t, r, "scan", Spec{Every: time.Minute}, c.fn)
		r.Start(t.Context())
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if c.runs.Load() != 1 || c.peak.Load() != 1 {
			t.Fatalf("runs %d, peak %d", c.runs.Load(), c.peak.Load())
		}
		if i := info(t, r, "scan"); i.State != Running || i.Runs != 1 || !i.NextRun.IsZero() {
			t.Fatalf("info %+v", i)
		}
		close(c.block)
		time.Sleep(2*time.Minute + time.Second)
		synctest.Wait()
		if c.runs.Load() != 3 {
			t.Fatalf("runs after release %d", c.runs.Load())
		}
		shutdown(t, r)
	})
}

func TestTimeoutEndsARun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{})
		c := counter{block: make(chan struct{})}
		mustRegister(t, r, "fetch", Spec{Every: time.Minute, Timeout: 30 * time.Second}, c.fn)
		r.Start(t.Context())
		time.Sleep(time.Minute + 31*time.Second)
		synctest.Wait()
		if c.cancelled.Load() != 1 || !info(t, r, "fetch").LastErr {
			t.Fatal("the run outlived its timeout")
		}
		shutdown(t, r)
	})
}

func TestPanicEndsTheRunOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{})
		mustRegister(t, r, "bad", Spec{Every: time.Minute}, func(context.Context) error { panic("boom") })
		r.Start(t.Context())
		time.Sleep(time.Minute)
		synctest.Wait()
		if !info(t, r, "bad").LastErr {
			t.Fatal("panic not recorded")
		}
		shutdown(t, r)
	})
}

func TestRegisterRefuses(t *testing.T) {
	t.Parallel()
	r := New(Options{})
	fn := func(context.Context) error { return nil }
	every := Spec{Every: time.Minute}
	bad := []struct {
		name string
		s    Spec
		fn   Func
	}{
		{"", every, fn}, {"x", every, nil}, {"x", Spec{}, fn},
		{"x", Spec{Every: time.Millisecond}, fn}, {"x", Spec{Every: -time.Second}, fn},
		{"x", Spec{Every: time.Minute, Timeout: -1}, fn},
		{string(make([]byte, MaxNameBytes+1)), every, fn},
	}
	for _, b := range bad {
		if err := r.Register(b.name, b.s, b.fn); err == nil {
			t.Errorf("registered %q %+v", b.name, b.s)
		}
	}
	mustRegister(t, r, "x", every, fn)
	if err := r.Register("x", every, fn); err == nil {
		t.Error("registered twice")
	}
	r.Start(t.Context())
	if err := r.Register("y", every, fn); err == nil {
		t.Error("registered after start")
	}
	shutdown(t, r)
}

func TestStartContextCancelsRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{})
		c := counter{block: make(chan struct{})}
		mustRegister(t, r, "a", Spec{Every: time.Minute}, c.fn)
		ctx, cancel := context.WithCancel(t.Context())
		r.Start(ctx)
		time.Sleep(time.Minute)
		synctest.Wait()
		cancel()
		synctest.Wait()
		if c.cancelled.Load() != 1 {
			t.Fatal("run not cancelled with the start context")
		}
		shutdown(t, r)
	})
}
