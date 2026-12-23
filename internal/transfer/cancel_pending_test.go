package transfer

import (
	"context"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
)

type noEvents struct{}

func (noEvents) Progress(int64, Progress) {}
func (noEvents) Finished(int64, Finished) {}

type noQuota struct{}

func (noQuota) Reserve(context.Context, string, int64, int64) (func(), error) {
	return func() {}, nil
}

// A request that arrives between the cancel of a prepared transfer and its
// removal must not start it: finish releases the transfer's source and
// budget while it would still run.
func TestCancelledTokenCannotStart(t *testing.T) {
	t.Parallel()
	m := New(Options{Quotas: noQuota{}, Events: noEvents{}})
	r := &record{owner: principalKey{1, "s"}, direction: Upload}
	token, err := m.create(t.Context(), r, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	state, ended := cancelLocked(r, errCancelled)
	m.mu.Unlock()
	if state != Cancelled || !ended {
		t.Fatalf("cancel: %s %v", state, ended)
	}
	if got, _ := m.consume(t.Context(), token, principal.Principal{UserID: 1, SessionID: "s"}, Upload, false); got != nil {
		t.Fatal("cancelled transfer started")
	}
	if !m.finish(r, Cancelled, nil, true) {
		t.Fatal("cancelled transfer not removed")
	}
}

// The same for a transfer whose time ran out: finish asks for the time
// before it takes the lock, where a request can still come in.
func TestExpiredTokenCannotStart(t *testing.T) {
	t.Parallel()
	var token string
	var m *Manager
	var started *record
	expiring := false
	m = New(Options{Quotas: noQuota{}, Events: noEvents{}, Now: func() time.Time {
		if expiring {
			expiring = false
			started, _ = m.consume(t.Context(), token, principal.Principal{UserID: 1, SessionID: "s"}, Upload, false)
		}
		return time.Now()
	}})
	r := &record{owner: principalKey{1, "s"}, direction: Upload}
	var err error
	if token, err = m.create(t.Context(), r, nil); err != nil {
		t.Fatal(err)
	}
	expiring = true
	m.expire(r)
	if expiring {
		t.Fatal("no request came in")
	}
	if started != nil {
		t.Fatal("expired transfer started")
	}
}
