package accounts

import (
	"context"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/store"
)

func TestGateAdmitsDrainsAndRefuses(t *testing.T) {
	t.Parallel()
	g := NewGate()
	release, err := g.Enter(2)
	if err != nil {
		t.Fatal(err)
	}
	drain, finish, err := g.retire(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.retire(2, 1); code(err) != fault.Unavailable {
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
	if _, _, err := g.retire(2, 1); err == nil {
		t.Fatal("a deleted id retired again")
	}
	// A failed deletion lifts the block.
	_, finish, _ = g.retire(4, 1)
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
	drain, finish, _ = g.retire(5, 1)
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
	// The wait ends when the request of the deletion ends, right after the
	// account was locked; no timer is involved.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l.sessions.mu.Lock()
	l.sessions.onPublish = cancel
	l.sessions.mu.Unlock()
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

// An operation that ends while the deletion waits lets the deletion go on
// at once, and the deletion removes what that operation wrote.
func TestDeleteGoesOnWhenTheOperationEndsDuringTheWait(t *testing.T) {
	t.Parallel()
	l := newLifecycle(t)
	l.s.Gate = NewGate()
	insertLegacy(t, l.s, 1, "admin", true, false, ManagedLocal, "x")
	insertLegacy(t, l.s, 2, "bob", false, false, ManagedLocal, "x")
	release, err := l.s.Gate.Enter(2)
	if err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	l.sessions.mu.Lock()
	l.sessions.onPublish = func() {
		// The operation writes its last row while the deletion waits.
		go func() {
			defer release()
			time.Sleep(20 * time.Millisecond)
			wrote <- l.s.DB.Write(context.Background(), func(tx *store.Tx) error {
				_, err := tx.ExecContext(context.Background(), `INSERT INTO hostops_rows (user_id, v) VALUES (2, 'late')`)
				return err
			})
		}()
	}
	l.sessions.mu.Unlock()
	if err := l.s.Delete(t.Context(), principaltest.Admin(1), 2); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if n := l.count(t, `SELECT count(*) FROM hostops_rows WHERE user_id = 2`); n != 0 {
		t.Fatalf("%d rows of the deleted account remain", n)
	}
}

// Two administrators who delete each other at the same time do not wait
// on each other: the second deletion is refused at once and leaves its
// target untouched, the first one goes on as soon as the request of the
// second ends.
func TestMutualDeletionDoesNotWaitOnItself(t *testing.T) {
	t.Parallel()
	l := newLifecycle(t)
	l.s.Gate = NewGate()
	insertLegacy(t, l.s, 1, "ann", true, false, ManagedLocal, "x")
	insertLegacy(t, l.s, 3, "ben", true, false, ManagedLocal, "x")
	insertLegacy(t, l.s, 4, "cid", true, false, ManagedLocal, "x")
	// Both delete requests were admitted by the edge.
	annReq, err := l.s.Gate.Enter(1)
	if err != nil {
		t.Fatal(err)
	}
	defer annReq()
	benReq, err := l.s.Gate.Enter(3)
	if err != nil {
		t.Fatal(err)
	}
	var second error
	l.sessions.mu.Lock()
	l.sessions.onPublish = func() {
		// ann has locked ben and waits for ben's request: ben's deletion
		// of ann arrives now.
		second = l.s.Delete(t.Context(), principaltest.Admin(3), 1)
		benReq()
	}
	l.sessions.mu.Unlock()
	start := time.Now()
	if err := l.s.Delete(t.Context(), principaltest.Admin(1), 3); err != nil {
		t.Fatal(err)
	}
	if code(second) != fault.Unavailable {
		t.Fatalf("the crossing deletion: %v", second)
	}
	if d := time.Since(start); d > RetireTimeout/2 {
		t.Fatalf("the deletions waited on each other for %v", d)
	}
	acc, err := l.s.Get(t.Context(), 1)
	if err != nil || acc.IsLocked {
		t.Fatalf("the refused deletion changed its target: %+v %v", acc, err)
	}
	if _, err := l.s.Get(t.Context(), 3); code(err) != fault.NotFound {
		t.Fatalf("the first deletion did not finish: %v", err)
	}
}
