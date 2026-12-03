package local

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// TestLimiterBoundsHangingCalls plays a network mount that stopped
// answering: two calls hang in the kernel. Callers get a timeout instead
// of waiting forever, the hanging calls keep their slots, further calls
// fail fast without starting another thread, and everything recovers
// when the mount answers again.
func TestLimiterBoundsHangingCalls(t *testing.T) {
	l := newLimiter(2, 100*time.Millisecond)
	hang := make(chan struct{})
	var started, discarded atomic.Int32
	for range 2 {
		_, err := call(context.Background(), l, func() (int, error) {
			started.Add(1)
			<-hang
			return 1, nil
		}, func(int) { discarded.Add(1) })
		wantCode(t, err, fault.FileTimeout)
	}
	if l.stuck.Load() != 2 {
		t.Fatalf("stuck = %d", l.stuck.Load())
	}
	begin := time.Now()
	err := do(context.Background(), l, func() error { started.Add(1); return nil })
	wantCode(t, err, fault.FileTimeout)
	if started.Load() != 2 {
		t.Fatal("a third call started while two hang")
	}
	if time.Since(begin) > 2*time.Second {
		t.Fatal("waiting caller was not bounded")
	}
	close(hang)
	deadline := time.Now().Add(2 * time.Second)
	for l.stuck.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if l.stuck.Load() != 0 || discarded.Load() != 2 {
		t.Fatalf("after recovery: stuck %d, discarded %d", l.stuck.Load(), discarded.Load())
	}
	if err := do(context.Background(), l, func() error { return nil }); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

// A cancelled caller never runs its call, even when a slot is free: a
// select between a free slot and a done context would pick either.
func TestLimiterCancel(t *testing.T) {
	l := newLimiter(1, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var ran atomic.Int32
	for range 2000 {
		wantCode(t, do(ctx, l, func() error { ran.Add(1); return nil }), fault.FileCancelled)
	}
	if ran.Load() != 0 {
		t.Fatalf("a cancelled call ran %d times", ran.Load())
	}
}

func TestHangingSourceShowsNotResponding(t *testing.T) {
	f := newFixture(t, false)
	f.src.lim = newLimiter(1, 50*time.Millisecond)
	hang := make(chan struct{})
	defer close(hang)
	_ = do(context.Background(), f.src.lim, func() error { <-hang; return nil })
	_, err := f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	if st := f.src.Status().State; st != StateNotResponding {
		t.Fatalf("state = %s", st)
	}
}

// A call that started and outlived its caller may still take effect: a
// change made by it has an unknown outcome. A call that never got a slot
// did nothing.
func TestAbandonedMutationHasUnknownOutcome(t *testing.T) {
	l := newLimiter(1, 50*time.Millisecond)
	hang := make(chan struct{})
	defer close(hang)
	started := do(context.Background(), l, func() error { <-hang; return nil })
	wantCode(t, mapMutationErr(started), fault.OutcomeUnknown)
	waited := do(context.Background(), l, func() error { return nil })
	wantCode(t, mapMutationErr(waited), fault.FileTimeout)
	// A read that timed out stays a timeout.
	wantCode(t, mapErr(started), fault.FileTimeout)
}
