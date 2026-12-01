package accounts

import (
	"context"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// RetireTimeout bounds how long a deletion waits for the operations its
// account already started (DataAccessGate.retire, timeout=30).
const RetireTimeout = 30 * time.Second

// msgDataUnavailable is the Python answer while an account's data is
// retired.
const msgDataUnavailable = "Account data is temporarily unavailable; retry the operation."

var (
	errDataUnavailable = fault.New(fault.Unavailable, msgDataUnavailable)
	errAccountGone     = fault.New(fault.AuthenticationNeeded, "")
)

// Gate admits the operations of an account and lets a deletion drain
// them (data_access.DataAccessGate). The HTTP edge and the realtime
// endpoint hold an admission for every request of a signed-in account
// that may change its data, from before the body is read until the
// handler returns; an automation run holds one from its dispatch until
// its outcome is stored. A deletion first stops new admissions for the account,
// then ends its sessions, then waits for the admitted operations, so that
// none of them writes after the account's rows were copied and removed.
// A deleted id is refused for good; ids are never reused.
//
// The gate is in-process: one server process owns the database.
type Gate struct {
	mu      sync.Mutex
	changed chan struct{} // closed and replaced on every release
	active  map[int64]int
	blocked map[int64]bool
	gone    map[int64]bool
}

// NewGate returns an empty gate.
func NewGate() *Gate {
	return &Gate{changed: make(chan struct{}), active: map[int64]int{}, blocked: map[int64]bool{}, gone: map[int64]bool{}}
}

// Enter admits one operation of userID. It fails with 503 while the
// account is being deleted and with authentication_required once it was.
// release must be called exactly once when the operation has finished.
func (g *Gate) Enter(userID int64) (release func(), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.gone[userID]:
		return nil, errAccountGone
	case g.blocked[userID]:
		return nil, errDataUnavailable
	}
	g.active[userID]++
	var once sync.Once
	return func() { once.Do(func() { g.leave(userID) }) }, nil
}

func (g *Gate) leave(userID int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active[userID]--; g.active[userID] <= 0 {
		delete(g.active, userID)
	}
	close(g.changed)
	g.changed = make(chan struct{})
}

// retire stops new admissions of userID for a deletion by actor. drain
// then waits until the admitted operations have finished, at most until
// timeout or ctx ends; finish lifts the block and, when the account was
// deleted, refuses the id for good. A second retire of the same account
// fails at once, and so does a retire by an actor whose own account is
// being retired: the actor's request holds an admission of its own, so
// two administrators deleting each other would otherwise wait on each
// other until both deletions time out with both accounts locked.
func (g *Gate) retire(userID, actor int64) (drain func(ctx context.Context, timeout time.Duration) error, finish func(deleted bool), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked[userID] || g.gone[userID] || g.blocked[actor] || g.gone[actor] {
		return nil, nil, errDataUnavailable
	}
	g.blocked[userID] = true
	drain = func(ctx context.Context, timeout time.Duration) error {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			g.mu.Lock()
			n, changed := g.active[userID], g.changed
			g.mu.Unlock()
			if n == 0 {
				return nil
			}
			select {
			case <-changed:
			case <-timer.C:
				return errDataUnavailable
			case <-ctx.Done():
				return errDataUnavailable
			}
		}
	}
	var once sync.Once
	finish = func(deleted bool) {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			delete(g.blocked, userID)
			if deleted {
				g.gone[userID] = true
			}
		})
	}
	return drain, finish, nil
}
