package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Shutdown cancels the runs in progress and waits for them; synctest
// fails on any goroutine left behind.
func TestShutdownCancelsRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{Grace: 5 * time.Second})
		a := counter{block: make(chan struct{})}
		b := counter{block: make(chan struct{})}
		mustRegister(t, r, "a", Spec{Every: time.Second}, a.fn)
		mustRegister(t, r, "b", Spec{Every: time.Second}, b.fn)
		r.Start(t.Context())
		time.Sleep(time.Second)
		synctest.Wait()
		shutdown(t, r)
		if a.cancelled.Load() != 1 || b.cancelled.Load() != 1 {
			t.Fatalf("cancelled %d and %d runs", a.cancelled.Load(), b.cancelled.Load())
		}
		// A second call returns the first result.
		shutdown(t, r)
	})
}

func TestShutdownReportsStuckJobs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{Grace: 2 * time.Second})
		release := make(chan struct{})
		mustRegister(t, r, "stuck", Spec{Every: time.Second}, func(context.Context) error { <-release; return nil })
		r.Start(t.Context())
		time.Sleep(time.Second)
		synctest.Wait()
		start := time.Now()
		err := r.Shutdown(context.Background())
		if !errors.Is(err, ErrNotStopped) || !strings.Contains(err.Error(), "stuck") {
			t.Fatalf("shutdown: %v", err)
		}
		if d := time.Since(start); d != 2*time.Second {
			t.Fatalf("shutdown took %s, grace 2s", d)
		}
		close(release)
		synctest.Wait()
	})
}

func TestShutdownBeforeStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{Grace: time.Hour})
		if r.grace != MaxShutdownGrace {
			t.Fatalf("grace %s", r.grace)
		}
		var c counter
		mustRegister(t, r, "x", Spec{Every: time.Second}, c.fn)
		shutdown(t, r)
		r.Start(t.Context())
		time.Sleep(time.Minute)
		synctest.Wait()
		if c.runs.Load() != 0 || info(t, r, "x").State != Stopped {
			t.Fatalf("runs %d after shutdown, info %+v", c.runs.Load(), info(t, r, "x"))
		}
	})
}

// TestShutdownUnderLoad stops many jobs with runs in progress; the race
// detector and synctest check that nothing is left.
func TestShutdownUnderLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{Store: newMemStore()})
		for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
			c := &counter{block: make(chan struct{})}
			mustRegister(t, r, name, Spec{Every: time.Second}, c.fn)
		}
		r.Start(t.Context())
		time.Sleep(10 * time.Second)
		synctest.Wait()
		shutdown(t, r)
		for _, i := range r.List() {
			if i.Runs != 0 || i.State != Stopped {
				t.Fatalf("after shutdown: %+v", i)
			}
		}
	})
}
