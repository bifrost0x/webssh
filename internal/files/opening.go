package files

import (
	"context"
	"sync"
	"time"
)

// An image preview or an editor open holds the whole file several times
// over until its answer is sent or parked: the raw bytes, their base64 or
// text form and the JSON body. Before the file is read, such a request
// reserves that working set from a budget shared by all users and from
// the share of its user; it waits at most openingWait for room and is then
// refused like a full handoff budget. The reservation ends once the answer
// is sent or parked, after which the handoff budget bounds it.
const (
	// openingBudget and openingShare are the least global budget and
	// per-user share. Both grow with MAX_EDITOR_FILE_SIZE, so that one
	// request of the largest file always fits.
	openingBudget = 128 << 20
	openingShare  = 64 << 20
	openingWait   = 30 * time.Second
	// The working set of a request as a multiple of the file size: raw
	// bytes, base64 and JSON for an image; raw bytes, text, base64 of the
	// original and JSON for the editor.
	imageFactor = 4
	editFactor  = 6
	// openingFloor is the least file size reserved for, so that small
	// files also count.
	openingFloor = 64 << 10
)

// openings counts the bytes reserved by image previews and editor opens,
// in total and per user.
type openings struct {
	mu      sync.Mutex
	free    int64
	perUser int64
	wait    time.Duration
	users   map[int64]int64
	changed chan struct{}
}

// openingsShare is the per-user share for MAX_EDITOR_FILE_SIZE
// maxEditorBytes: two editor opens of the largest file, at least
// openingShare. The global budget is twice the share.
func openingsShare(maxEditorBytes int64) int64 {
	return max(openingShare, 2*editFactor*maxEditorBytes)
}

func newOpenings(maxEditorBytes int64) *openings {
	perUser := openingsShare(maxEditorBytes)
	return &openings{
		free: max(openingBudget, 2*perUser), perUser: perUser, wait: openingWait,
		users: map[int64]int64{}, changed: make(chan struct{}),
	}
}

// acquire reserves n bytes for user, waiting at most o.wait or until ctx
// ends.
func (o *openings) acquire(ctx context.Context, user, n int64) bool {
	timer := time.NewTimer(o.wait)
	defer timer.Stop()
	for {
		changed, ok := o.take(user, n)
		if ok {
			return true
		}
		select {
		case <-changed:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (o *openings) take(user, n int64) (<-chan struct{}, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.free >= n && o.users[user]+n <= o.perUser {
		o.free -= n
		o.users[user] += n
		return nil, true
	}
	return o.changed, false
}

func (o *openings) release(user, n int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.free += n
	if o.users[user] -= n; o.users[user] <= 0 {
		delete(o.users, user)
	}
	close(o.changed)
	o.changed = make(chan struct{})
}

// used returns the bytes user holds.
func (o *openings) used(user int64) int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.users[user]
}

// reservation is what one request holds of openings. It is used by one
// goroutine.
type reservation struct {
	o            *openings
	user, factor int64
	held         int64
}

func (o *openings) start(user, factor int64) *reservation {
	return &reservation{o: o, user: user, factor: factor}
}

// cover makes the reservation hold the working set of a file of size
// bytes, or fails with errHandoffBusy.
func (r *reservation) cover(ctx context.Context, size int64) error {
	n := r.factor*max(size, openingFloor) - r.held
	if n <= 0 {
		return nil
	}
	if !r.o.acquire(ctx, r.user, n) {
		return errHandoffBusy
	}
	r.held += n
	return nil
}

// release gives the reservation back; it may run more than once.
func (r *reservation) release() {
	if r.held > 0 {
		r.o.release(r.user, r.held)
		r.held = 0
	}
}
