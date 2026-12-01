package accounts

import (
	"context"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

func TestGateAdmitsDrainsAndRefuses(t *testing.T) {
	t.Parallel()
	g := NewGate()
	release, err := g.Enter(2)
	if err != nil {
		t.Fatal(err)
	}
	drain, finish, err := g.retire(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.retire(2); code(err) != fault.Unavailable {
		t.Fatalf("second retire: %v", err)
	}
	if _, err := g.Enter(2); code(err) != fault.Unavailable {
		t.Fatalf("admitted while retired: %v", err)
	}
	other, err := g.Enter(3)
	if err != nil {
		t.Fatalf("another account refused: %v", err)
	}
	other()
	if err := drain(t.Context(), 20*time.Millisecond); code(err) != fault.Unavailable {
		t.Fatalf("drain without the release: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- drain(t.Context(), 5*time.Second) }()
	release()
	release() // a second call is harmless
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	finish(true)
	if _, err := g.Enter(2); code(err) != fault.AuthenticationNeeded {
		t.Fatalf("deleted id admitted: %v", err)
	}
	if _, _, err := g.retire(2); err == nil {
		t.Fatal("a deleted id retired again")
	}
	// A failed deletion lifts the block.
	_, finish, _ = g.retire(4)
	finish(false)
	if r, err := g.Enter(4); err != nil {
		t.Fatalf("after a failed deletion: %v", err)
	} else {
		r()
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, _ := g.Enter(5)
	defer r()
	drain, finish, _ = g.retire(5)
	defer finish(false)
	if err := drain(ctx, time.Hour); code(err) != fault.Unavailable {
		t.Fatalf("drain after the context ended: %v", err)
	}
}

// A deletion that cannot drain the account's running operations fails
// with 503, leaves the account in place and locked, and lets a later
// attempt succeed.
func TestDeleteWaitsForRunningOperations(t *testing.T) {
	t.Parallel()
	l := newLifecycle(t)
	l.s.Gate = NewGate()
	insertLegacy(t, l.s, 1, "admin", true, false, ManagedLocal, "x")
	insertLegacy(t, l.s, 2, "bob", false, false, ManagedLocal, "x")
	admin := principaltest.Admin(1)
	release, err := l.s.Gate.Enter(2)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := l.s.Delete(ctx, admin, 2); code(err) != fault.Unavailable {
		t.Fatalf("delete with a running operation: %v", err)
	}
	acc, err := l.s.Get(t.Context(), 2)
	if err != nil || !acc.IsLocked {
		t.Fatalf("after the failed deletion: %+v %v", acc, err)
	}
	release()
	if err := l.s.Delete(t.Context(), admin, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.Gate.Enter(2); code(err) != fault.AuthenticationNeeded {
		t.Fatalf("deleted id admitted: %v", err)
	}
}
