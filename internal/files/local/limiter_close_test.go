package local

import (
	"context"
	"path/filepath"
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
