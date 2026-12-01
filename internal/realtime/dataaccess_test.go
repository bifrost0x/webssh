package realtime

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

type refusingGate struct {
	mu      sync.Mutex
	refuse  bool
	entered int
}

func (g *refusingGate) Enter(int64) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse {
		return nil, fault.New(fault.Unavailable, "")
	}
	g.entered++
	return func() {}, nil
}

// A mutating request holds a data admission while its handler runs; a
// refused admission answers without running it. Read-only requests take
// none.
func TestMutatingRequestNeedsDataAdmission(t *testing.T) {
	t.Parallel()
	var ran atomic.Int32
	g := &refusingGate{}
	e := newEnv(t, Config{RecheckInterval: time.Hour}, testRoutes(&ran, nil))
	e.srv.deps.DataAccess = g
	c := e.open(1, "s1")
	if r := c.request(`{"v":1,"t":"test.mutate","id":"m1"}`); !r.OK || ran.Load() != 1 || g.entered != 1 {
		t.Fatalf("admitted: %+v ran=%d entered=%d", r, ran.Load(), g.entered)
	}
	if r := c.request(`{"v":1,"t":"test.echo","id":"e","p":{}}`); !r.OK || g.entered != 1 {
		t.Fatalf("read-only: %+v entered=%d", r, g.entered)
	}
	g.mu.Lock()
	g.refuse = true
	g.mu.Unlock()
	if r := c.request(`{"v":1,"t":"test.mutate","id":"m2"}`); r.OK || errCode(r) != fault.Unavailable || ran.Load() != 1 {
		t.Fatalf("refused: %+v ran=%d", r, ran.Load())
	}
}
