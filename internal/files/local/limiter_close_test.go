package local

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/files"
)

// A call that outlives its caller may still read the descriptor of a
// directory the caller closes on return. The close must wait for it; the
// race detector reports the overlap otherwise.
func TestCloseWaitsForAbandonedCall(t *testing.T) {
	f := newFixture(t, false)
	writeFile(t, filepath.Join(f.root, "slow.txt"), "x")
	b := f.open(t)
	release := make(chan struct{})
	var hung atomic.Bool
	orig := fstatat
	fstatat = func(dirfd int, path string, st *unix.Stat_t, flags int) error {
		if path == "slow.txt" && hung.CompareAndSwap(false, true) {
			<-release
		}
		return orig(dirfd, path, st, flags)
	}
	t.Cleanup(func() { fstatat = orig })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := b.Remove(ctx, "/slow.txt", false, files.Budget{MaxMembers: 10, MaxDepth: 4}); err == nil {
		t.Fatal("remove returned without waiting for the hanging call")
	}
	if !hung.Load() {
		t.Fatal("the call did not hang")
	}
	if n := len(b.src.lim.abandoned()); n != 1 {
		t.Fatalf("abandoned calls = %d, want 1", n)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for len(b.src.lim.abandoned()) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("abandoned call never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Closes queued behind a call that does not return wait in one queue,
// not in a goroutine each, run only after the call returned, and a close
// queued while no call runs is not held back.
func TestCleanupQueueWaitsForAbandonedCalls(t *testing.T) {
	l := newLimiter(4, time.Second)
	stuck := l.track()
	before := runtime.NumGoroutine()
	var closed atomic.Int64
	for range 200 {
		cleanup(l, func() error { closed.Add(1); return nil })
	}
	if n := runtime.NumGoroutine() - before; n > 2 {
		t.Fatalf("%d goroutines for 200 queued closes", n)
	}
	time.Sleep(50 * time.Millisecond)
	if n := closed.Load(); n != 0 {
		t.Fatalf("%d closes ran while the call still used the descriptor", n)
	}
	l.release(stuck)
	deadline := time.Now().Add(5 * time.Second)
	for closed.Load() != 200 {
		if time.Now().After(deadline) {
			t.Fatalf("closes after release: %d of 200", closed.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	var direct atomic.Bool
	cleanup(l, func() error { direct.Store(true); return nil })
	if !direct.Load() {
		t.Fatal("a close with no running call did not run at once")
	}
}

// While as many closes wait as the bound allows, the source takes no new
// call; once the hanging call returned, it works again.
func TestBackloggedSourceRefusesNewCalls(t *testing.T) {
	l := newLimiter(4, time.Second)
	stuck := l.track()
	for range maxDeferredCleanups {
		cleanup(l, func() error { return nil })
	}
	if err := do(t.Context(), l, func() error { return nil }); !errors.Is(err, errNotResponding) {
		t.Fatalf("call on a backlogged source: %v", err)
	}
	l.release(stuck)
	deadline := time.Now().Add(5 * time.Second)
	for l.backlogged() {
		if time.Now().After(deadline) {
			t.Fatal("the queue did not drain")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := do(t.Context(), l, func() error { return nil }); err != nil {
		t.Fatalf("call after the queue drained: %v", err)
	}
}
