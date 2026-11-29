package ldap

import (
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// TestConfirmChecksTheDirectoryAtOnce covers a sign-in without a
// directory bind within the revalidation interval: the directory is asked
// although the last check is fresh.
func TestConfirmChecksTheDirectoryAtOnce(t *testing.T) {
	t.Parallel()
	t.Run("account without identity", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.accounts.add(Account{ID: 7, Username: "local"})
		if err := f.svc.Confirm(t.Context(), 7); err != nil || f.dir.lookups != 0 {
			t.Fatalf("%v, %d lookups", err, f.dir.lookups)
		}
	})
	t.Run("entry still eligible", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.linkUser(t, 7, "alice", "uuid-a", "pw-a")
		f.now = f.now.Add(time.Second)
		if err := f.svc.Confirm(t.Context(), 7); err != nil || f.dir.lookups != 1 {
			t.Fatalf("%v, %d lookups", err, f.dir.lookups)
		}
		if _, checked := f.revalidation(t, 7); !checked.Equal(f.now) {
			t.Fatal("check not recorded")
		}
		if f.sessions.count(7) != 0 {
			t.Fatal("sessions ended")
		}
	})
	for name, setup := range map[string]func(f *fixture){
		"locked by the filter": func(f *fixture) { delete(f.dir.entries, "alice") },
		"subject changed":      func(f *fixture) { f.dir.add("alice", "uuid-other", "pw-a") },
		"LDAP off":             func(f *fixture) { f.svc.Enabled = false },
		"required check":       func(f *fixture) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.linkUser(t, 7, "alice", "uuid-a", "pw-a")
			if name == "required check" {
				f.require(t, 7)
			}
			setup(f)
			gen := f.accounts.get(7).Generation
			if err := f.svc.Confirm(t.Context(), 7); !fault.Is(err, fault.AuthenticationNeeded) {
				t.Fatalf("confirm: %v", err)
			}
			if f.accounts.get(7).Generation != gen+1 || f.sessions.count(7) != 1 {
				t.Fatal("access not ended")
			}
		})
	}
	t.Run("directory down", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.linkUser(t, 7, "alice", "uuid-a", "pw-a")
		f.dir.down = true
		gen := f.accounts.get(7).Generation
		err := f.svc.Confirm(t.Context(), 7)
		if !fault.Is(err, fault.Unavailable) {
			t.Fatalf("confirm: %v", err)
		}
		if fe, _ := fault.From(err); fe.Message != "Directory sign-in is temporarily unavailable" {
			t.Fatalf("message %q", fe.Message)
		}
		if f.accounts.get(7).Generation != gen || f.sessions.count(7) != 0 {
			t.Fatal("an unreachable directory refuses the request only, as the password sign-in does")
		}
	})
}
