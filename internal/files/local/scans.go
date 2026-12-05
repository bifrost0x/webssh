package local

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"sync"
)

// scanGroup runs the discovery scans of a service and ends them with it.
// Starting a scan and closing the group exclude each other, so no scan is
// added once Close waits for the others.
type scanGroup struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
	life   context.Context
	stop   context.CancelFunc
}

func newScanGroup() *scanGroup {
	g := &scanGroup{}
	g.life, g.stop = context.WithCancel(context.Background())
	return g
}

// start runs fn in a goroutine of the group, with the life of the group;
// once close began it runs nothing and returns false.
func (g *scanGroup) start(fn func(life context.Context)) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Go(func() { fn(g.life) })
	return true
}

// close ends the scans that run, waits for them and refuses new ones.
func (g *scanGroup) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.stop()
	g.wg.Wait()
}

// mountTableMax bounds the read of the mount table; a larger one counts
// as unreadable.
const mountTableMax = 8 << 20

var errMountTableSize = errors.New("the mount table is too large")

// mountTable returns the mount table of the process; tests replace it.
// Local sources run on Linux only (O_PATH, renameat2), where every
// process can read its own.
var mountTable = func() ([]byte, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, mountTableMax+1))
	if err == nil && len(b) > mountTableMax {
		err = errMountTableSize
	}
	return b, err
}

// mounts is a fingerprint of the mount table; ok is false when it could
// not be read, and then matches nothing.
type mounts struct {
	sum [sha256.Size]byte
	ok  bool
}

func currentMounts() mounts {
	b, err := mountTable()
	if err != nil {
		return mounts{}
	}
	return mounts{sha256.Sum256(b), true}
}

func (m mounts) same(o mounts) bool { return m.ok && o.ok && m.sum == o.sum }
