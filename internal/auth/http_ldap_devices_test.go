package auth

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// fakeDirectory accepts one name and password.
type fakeDirectory struct {
	name, password string
	userID         int64
}

func (fakeDirectory) Name() string { return "ldap" }

func (d fakeDirectory) Authenticate(_ context.Context, username, secret string) (int64, error) {
	if username != d.name || secret != d.password {
		return 0, fault.New(fault.AuthFailed, "")
	}
	return d.userID, nil
}

// The directory sign-in makes the browser a known device and honours the
// cookie like the local sign-in (ldap_routes.py): a browser with the
// cookie passes the name ceiling of the endpoint ldap_login.
func TestDirectorySignInKnownDevice(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	acc := e.createUser(t, "owner", "localpass1")
	d := &DirectorySignIn{Flow: e.flow, Provider: fakeDirectory{"owner", "dirpass1", acc.ID}, Rule: Rule{Limit: 1000, Window: time.Minute}}
	d.Register(e.mux)
	owner := e.browser()
	owner.do("POST", PathLDAPLogin, creds("owner", "dirpass1"))
	if !signedIn(owner) || owner.cookies["session_device"] == "" {
		t.Fatalf("no known-device cookie after the directory sign-in: %v", owner.cookies)
	}
	device := owner.cookies["session_device"]
	owner.do("POST", "/logout", nil)

	for i := range 4 {
		e.browser().from(10+i).do("POST", PathLDAPLogin, creds("owner", "wrong"))
	}
	stranger := e.browser().from(21)
	stranger.do("POST", PathLDAPLogin, creds("owner", "dirpass1"))
	if signedIn(stranger) {
		t.Fatal("a browser without the cookie passed the ceiling")
	}
	owner.from(30).do("POST", PathLDAPLogin, creds("owner", "dirpass1"))
	if !signedIn(owner) {
		t.Fatal("the known browser is locked out of the directory sign-in")
	}
	if owner.cookies["session_device"] == device {
		t.Fatal("the cookie was not renewed")
	}
}

// spellingDirectory matches every spelling of a name to one entry, as a
// directory's caseIgnoreMatch does for full-width and mathematical
// letters, and reserves the attempt per entry like internal/auth/ldap.
type spellingDirectory struct {
	flow     *Flow
	password string
	userID   int64
}

func (spellingDirectory) Name() string { return "ldap" }

func (d spellingDirectory) Authenticate(ctx context.Context, _, secret string) (int64, error) {
	release, ok := d.flow.ReserveSubjectAttempt(ctx, "ldap_login", "corp\x00uuid-owner", d.userID)
	if !ok {
		return 0, fault.New(fault.RateLimited, "")
	}
	if secret != d.password {
		return 0, fault.New(fault.AuthFailed, "")
	}
	release()
	return d.userID, nil
}

// Spellings of one directory name have their own name buckets; the
// ceiling per name still holds for the directory entry they all match.
// A browser with a known-device cookie passes it.
func TestDirectorySignInCeilingPerEntry(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t) // name ceiling 4 per minute
	acc := e.createUser(t, "owner", "localpass1")
	d := &DirectorySignIn{Flow: e.flow, Provider: spellingDirectory{e.flow, "dirpass1", acc.ID}, Rule: Rule{Limit: 1000, Window: time.Minute}}
	d.Register(e.mux)
	owner := e.browser()
	owner.do("POST", PathLDAPLogin, creds("owner", "dirpass1"))
	if !signedIn(owner) {
		t.Fatal("owner not signed in")
	}
	owner.do("POST", "/logout", nil)
	spellings := []string{"ｏwner", "oｗner", "owｎer", "owneｒ"}
	for i, name := range spellings {
		e.browser().from(10+i).do("POST", PathLDAPLogin, creds(name, "wrong"))
	}
	stranger := e.browser().from(30)
	rec := stranger.do("POST", PathLDAPLogin, creds("ｏｗner", "dirpass1"))
	if signedIn(stranger) || e.pages.last().login.LDAPError != msgTooManyLogins {
		t.Fatal("a new spelling passed the ceiling of the directory entry")
	}
	requireThrottled(t, rec)
	if got := e.pages.last().login.Username; got != "ｏｗner" {
		t.Fatalf("the directory form loses the name: %q", got)
	}
	owner.from(31).do("POST", PathLDAPLogin, creds("owner", "dirpass1"))
	if !signedIn(owner) {
		t.Fatal("the known browser is locked out")
	}
}

// A known-device cookie counts only at the sign-in route that issued it
// and only for its own account. The owner of a local account "alice"
// gets a cookie from the local form and presents it at the directory
// sign-in for the directory user "alice", whose entry belongs to another
// account; renewing the cookie after every few guesses must not lift the
// ceilings of that entry.
func TestDirectorySignInForeignLocalDeviceCookie(t *testing.T) {
	t.Parallel()
	for _, withCookie := range []bool{false, true} {
		e := newDeviceEnv(t)                   // name ceiling 4 per minute
		e.createUser(t, "alice", "localpass1") // the attacker's local account
		local := e.createUser(t, "asmith", "asmithlocal1")
		d := &DirectorySignIn{Flow: e.flow, Provider: spellingDirectory{e.flow, "dirpass1", local.ID},
			Rule: Rule{Limit: 1000, Window: time.Minute}}
		d.Register(e.mux)

		attacker := e.browser()
		source := 10
		wrong := 0
		for round := range 4 {
			if withCookie {
				attacker.from(100+round).do("POST", "/login", creds("alice", "localpass1"))
				attacker.do("POST", "/logout", nil)
			}
			for range DeviceFailureBudget - 1 {
				attacker.from(source).do("POST", PathLDAPLogin, creds("alice", "wrong"))
				source++
				wrong++
			}
		}
		attacker.from(source).do("POST", PathLDAPLogin, creds("alice", "dirpass1"))
		if signedIn(attacker) {
			t.Errorf("cookie=%v: the ceilings of the directory entry did not hold after %d wrong guesses", withCookie, wrong)
		}
	}
}

// A directory cookie issued to one account does not lift the per-entry
// ceiling of an entry linked to another account, even for the same
// submitted name.
func TestDirectoryDeviceCookieOfAnotherAccount(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	other := e.createUser(t, "other", "otherpass1")
	local := e.createUser(t, "asmith", "asmithlocal1")
	d := &DirectorySignIn{Flow: e.flow, Provider: spellingDirectory{e.flow, "dirpass1", local.ID},
		Rule: Rule{Limit: 1000, Window: time.Minute}}
	d.Register(e.mux)
	w := httptest.NewRecorder()
	e.flow.Devices.Remember(w, other, DeviceLDAP, "alice")
	attacker := e.browser()
	attacker.cookies["session_device"] = w.Result().Cookies()[0].Value
	for i := range DeviceFailureBudget - 1 {
		attacker.from(10+i).do("POST", PathLDAPLogin, creds("alice", "wrong"))
	}
	// Another spelling has its own name bucket; the entry's bucket is full.
	attacker.from(20).do("POST", PathLDAPLogin, creds("ａlice", "dirpass1"))
	if signedIn(attacker) || e.pages.last().login.LDAPError != msgTooManyLogins {
		t.Fatal("a cookie of another account passed the ceiling of the directory entry")
	}
}

// A cookie from the directory sign-in does not count at the local form,
// where the same name belongs to another person's local account.
func TestLocalSignInForeignDirectoryDeviceCookie(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	dirAccount := e.createUser(t, "bobdir", "unused-pass1")
	e.createUser(t, "bob", "bobpass1")
	d := &DirectorySignIn{Flow: e.flow, Provider: fakeDirectory{"bob", "dirpass1", dirAccount.ID}, Rule: Rule{Limit: 1000, Window: time.Minute}}
	d.Register(e.mux)
	attacker := e.browser()
	attacker.do("POST", PathLDAPLogin, creds("bob", "dirpass1"))
	if !signedIn(attacker) || attacker.cookies["session_device"] == "" {
		t.Fatal("no directory cookie")
	}
	attacker.do("POST", "/logout", nil)
	for i := range 4 {
		attacker.from(10+i).do("POST", "/login", creds("bob", "wrong"))
	}
	attacker.from(20).do("POST", "/login", creds("bob", "bobpass1"))
	if signedIn(attacker) {
		t.Fatal("a directory cookie lifted the name ceiling of a local account")
	}
}

// The directory sign-in returns to the checked next= of its form, like the
// local one; an open redirect target becomes the root.
func TestDirectorySignInFollowsNext(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	acc := e.createUser(t, "owner", "localpass1")
	d := &DirectorySignIn{Flow: e.flow, Provider: fakeDirectory{"owner", "dirpass1", acc.ID}, Rule: Rule{Limit: 1000, Window: time.Minute}}
	d.Register(e.mux)
	rec := e.browser().do("POST", PathLDAPLogin+"?next=/files%3Fpath%3D%2Fsrv", creds("owner", "dirpass1"))
	if rec.Code != 302 || rec.Header().Get("Location") != "/files?path=/srv" {
		t.Fatalf("next: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = e.browser().from(2).do("POST", PathLDAPLogin+"?next=//evil.example", creds("owner", "dirpass1"))
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("open redirect: %q", rec.Header().Get("Location"))
	}
}

// An account that was unlinked from the directory while its sign-in was
// under way gets no session and no known-device cookie.
func TestDirectorySignInRefusesAnUnlinkedAccount(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	acc := e.createUser(t, "owner", "localpass1")
	d := &DirectorySignIn{Flow: e.flow, Provider: fakeDirectory{"owner", "dirpass1", acc.ID}, Rule: Rule{Limit: 1000, Window: time.Minute},
		Still: func(_ context.Context, id int64) error {
			if id != acc.ID {
				t.Errorf("asked for account %d", id)
			}
			return fault.New(fault.AuthFailed, "")
		}}
	d.Register(e.mux)
	b := e.browser()
	b.do("POST", PathLDAPLogin, creds("owner", "dirpass1"))
	if signedIn(b) || b.cookies["session_device"] != "" {
		t.Fatalf("signed in: %v", b.cookies)
	}
}
