package accounts

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

// Two administrators. The first demotes the second; a request of the
// second that was admitted while it still was an administrator (its
// principal carries the old rights, as in
// TestDemoteLastAdministratorIsRefused) then locks the first. Expected:
// the request of the demoted account changes nothing. If it is applied,
// the only administrator left is locked.
func TestDemotedActorCannotLockRemainingAdministrator(t *testing.T) {
	l := newLifecycle(t)
	insertLegacy(t, l.s, 1, "alice", true, false, ManagedLocal, "x")
	insertLegacy(t, l.s, 2, "bob", true, false, ManagedLocal, "x")
	if _, err := l.s.Manage(t.Context(), principaltest.Admin(1), 2, ActionDemote); err != nil {
		t.Fatalf("demote: %v", err)
	}
	_, err := l.s.Manage(t.Context(), principaltest.Admin(2), 1, ActionLock)
	working := l.count(t, `SELECT count(*) FROM accounts_users WHERE is_admin = 1 AND is_locked = 0`)
	t.Logf("lock by the demoted account: err=%v; administrators that can sign in: %d", err, working)
	if !fault.Is(err, fault.Forbidden) || working != 1 {
		t.Errorf("a demoted account locked the last administrator (err=%v, usable administrators=%d)", err, working)
	}
}

// The same stale principal with the other actions.
func TestDemotedActorCannotManageAccounts(t *testing.T) {
	for _, c := range []struct {
		action string
		target int64
	}{{ActionPromote, 2}, {ActionPromote, 3}, {ActionLock, 3}, {ActionDemote, 4}, {ActionDelete, 3}} {
		l := newLifecycle(t)
		insertLegacy(t, l.s, 1, "alice", true, false, ManagedLocal, "x")
		insertLegacy(t, l.s, 2, "bob", true, false, ManagedLocal, "x")
		insertLegacy(t, l.s, 3, "carol", false, false, ManagedLocal, "x")
		insertLegacy(t, l.s, 4, "dave", true, false, ManagedLocal, "x")
		if _, err := l.s.Manage(t.Context(), principaltest.Admin(1), 2, ActionDemote); err != nil {
			t.Fatalf("demote: %v", err)
		}
		var err error
		if c.action == ActionDelete {
			err = l.s.Delete(t.Context(), principaltest.Admin(2), c.target)
		} else {
			_, err = l.s.Manage(t.Context(), principaltest.Admin(2), c.target, c.action)
		}
		t.Logf("%s of %d by the demoted account: err=%v", c.action, c.target, err)
		if !fault.Is(err, fault.Forbidden) {
			t.Errorf("%s of %d by a demoted account was not refused: %v", c.action, c.target, err)
		}
	}
}

// Add user by an administrator that was demoted after the route admitted
// it. Expected: no account is created, least of all a new administrator.
func TestDemotedActorCannotCreateAccounts(t *testing.T) {
	for _, admin := range []bool{true, false} {
		l := newLifecycle(t)
		insertLegacy(t, l.s, 1, "alice", true, false, ManagedLocal, "x")
		insertLegacy(t, l.s, 2, "bob", true, false, ManagedLocal, "x")
		if _, err := l.s.Manage(t.Context(), principaltest.Admin(1), 2, ActionDemote); err != nil {
			t.Fatalf("demote: %v", err)
		}
		actor := principaltest.Admin(2)
		_, err := l.s.Create(t.Context(), CreateRequest{Username: "mallory", Password: "fixture-pw1", ByAdmin: true, Admin: admin, Actor: &actor})
		created := l.count(t, `SELECT count(*) FROM accounts_users WHERE username = 'mallory'`)
		if !fault.Is(err, fault.Forbidden) || created != 0 {
			t.Errorf("admin=%v: a demoted account created an account (err=%v, rows=%d)", admin, err, created)
		}
	}
}

// The same request by an administrator that still holds the role works.
func TestActorCreatesAccount(t *testing.T) {
	l := newLifecycle(t)
	insertLegacy(t, l.s, 1, "alice", true, false, ManagedLocal, "x")
	actor := principaltest.Admin(1)
	if _, err := l.s.Create(t.Context(), CreateRequest{Username: "carol", Password: "fixture-pw1", ByAdmin: true, Actor: &actor}); err != nil {
		t.Fatalf("create: %v", err)
	}
}
