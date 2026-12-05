package smb

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	smb2 "github.com/hirochachacha/go-smb2/v2"
)

// watchStall ends the session only for a call that is still running grace
// after its context ended; a call that returns in time, or whose context
// never ends, is left alone.
func TestWatchStall(t *testing.T) {
	t.Parallel()
	const grace = 20 * time.Millisecond
	var aborted atomic.Int32
	abort := func() { aborted.Add(1) }

	ctx, cancel := context.WithCancel(t.Context())
	returned := watchStall(ctx, grace, abort)
	cancel()
	time.Sleep(grace / 4)
	returned() // answered within the grace
	time.Sleep(3 * grace)
	if aborted.Load() != 0 {
		t.Fatal("aborted a call that returned within the grace")
	}

	returned = watchStall(t.Context(), grace, abort)
	time.Sleep(3 * grace)
	returned()
	if aborted.Load() != 0 {
		t.Fatal("aborted a call whose context did not end")
	}

	ctx, cancel = context.WithTimeout(t.Context(), grace)
	defer cancel()
	returned = watchStall(ctx, grace, abort)
	deadline := time.Now().Add(time.Second)
	for aborted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(grace / 4)
	}
	returned()
	if aborted.Load() != 1 {
		t.Fatalf("aborted %d times, want once for the stalled call", aborted.Load())
	}
}

// A request without an answer ends the source only after
// max(IOIdleTimeout, MinStallGrace), so a Windows server that answers a
// CREATE after an oplock break (about 35 seconds) keeps the source.
func TestStallGraceCoversAnOplockBreak(t *testing.T) {
	for _, c := range []struct{ idle, grace, want time.Duration }{
		{30 * time.Second, 0, MinStallGrace},
		{5 * time.Second, 0, MinStallGrace},
		{90 * time.Second, 0, 90 * time.Second},
		{30 * time.Second, 2 * time.Second, 2 * time.Second},
	} {
		b := newBackend(nil, nil, Config{IOIdleTimeout: c.idle, StallGrace: c.grace}, smb2.SecurityInfo{})
		if b.stallGrace != c.want {
			t.Errorf("idle %v, grace %v: stall grace %v, want %v", c.idle, c.grace, b.stallGrace, c.want)
		}
	}
	if MinStallGrace < 35*time.Second {
		t.Fatalf("MinStallGrace %v is shorter than an oplock break", MinStallGrace)
	}
}
