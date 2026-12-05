package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/store"
)

type testDeviceCookie struct{}

func (testDeviceCookie) Name() string { return "session_device" }
func (testDeviceCookie) Set(w http.ResponseWriter, v string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{Name: "session_device", Value: v, Expires: exp, HttpOnly: true})
}

type tightSettings struct{}

func (tightSettings) RegistrationEnabled(context.Context) (bool, error) { return false, nil }
func (tightSettings) LoginLimits(context.Context) (int, int, int, error) {
	return 3, 4, 128, nil
}

func newDeviceEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, false)
	e.flow.Settings = tightSettings{}
	e.flow.Devices = &Devices{MAC: e.flow.MAC, Cookie: testDeviceCookie{}, Accounts: e.flow.Accounts, Now: e.clock.now}
	return e
}

func (b *browser) from(n int) *browser {
	b.ip = "198.51.100." + strconv.Itoa(n) + ":4000"
	return b
}

func signedIn(b *browser) bool { return b.cookies["session"] != "" }

// limited reports whether the last answer was the rate-limit flash.
func limited(e *env) bool {
	c := e.pages.last()
	return len(c.login.Flashes) == 1 && c.login.Flashes[0].Message == msgTooManyLogins
}

func TestKnownDeviceSkipsTheNameCeiling(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	e.createUser(t, "owner", "rightpass1")
	owner := e.browser()
	owner.do("POST", "/login", creds("owner", "rightpass1"))
	if !signedIn(owner) || owner.cookies["session_device"] == "" {
		t.Fatalf("no known-device cookie after the password step: %v", owner.cookies)
	}
	device := owner.cookies["session_device"]
	owner.do("POST", "/logout", nil)

	// A sender spread over many sources uses up the ceiling of the name.
	for i := range 4 {
		e.browser().from(10+i).do("POST", "/login", creds("owner", "wrong"))
		if limited(e) {
			t.Fatalf("attempt %d limited", i)
		}
	}
	e.browser().from(20).do("POST", "/login", creds("Owner ", "wrong"))
	if !limited(e) {
		t.Fatal("the name ceiling did not apply")
	}
	stranger := e.browser().from(21)
	stranger.do("POST", "/login", creds("owner", "rightpass1"))
	if signedIn(stranger) {
		t.Fatal("a browser without the cookie passed the ceiling")
	}
	// The known browser still signs in, from another source too.
	owner.from(30).do("POST", "/login", creds("owner", "rightpass1"))
	if !signedIn(owner) {
		t.Fatalf("the known browser is locked out: %+v", e.pages.last())
	}
	if owner.cookies["session_device"] == device {
		t.Fatal("the cookie was not renewed")
	}

	// A copied cookie gives a small budget of failures only.
	thief := e.browser()
	thief.cookies["session_device"] = owner.cookies["session_device"]
	for i := range DeviceFailureBudget {
		thief.from(40+i).do("POST", "/login", creds("owner", "wrong"))
		if limited(e) {
			t.Fatalf("failure %d within the budget limited", i)
		}
	}
	thief.from(50).do("POST", "/login", creds("owner", "rightpass1"))
	if signedIn(thief) || !limited(e) {
		t.Fatal("the cookie budget did not end the exemption")
	}
	// The per-source limit applies with the cookie as well.
	other := e.browser()
	other.cookies["session_device"] = owner.cookies["session_device"]
	for range 3 {
		other.from(60).do("POST", "/login", creds("nobody", "wrong"))
	}
	other.from(60).do("POST", "/login", creds("nobody", "wrong"))
	if !limited(e) {
		t.Fatal("per-source limit skipped")
	}
}

func TestKnownDeviceCookieChecks(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	acc := e.createUser(t, "owner", "rightpass1")
	e.createUser(t, "other", "rightpass1")
	d := e.flow.Devices
	w := httptest.NewRecorder()
	d.Remember(w, acc, DeviceLocal, " OWNER ")
	value := w.Result().Cookies()[0].Value
	if exp := w.Result().Cookies()[0].Expires; exp.Sub(e.clock.now()) != DeviceMaxAge {
		t.Fatalf("expiry %v", exp)
	}
	trusted := func(v, name string) bool {
		r := httptest.NewRequest("POST", "/login", nil)
		r.AddCookie(&http.Cookie{Name: "session_device", Value: v})
		nonce, _ := d.Trusted(r, DeviceLocal, name)
		return nonce != ""
	}
	if !trusted(value, "owner") || !trusted(value, "Owner") {
		t.Fatal("valid cookie refused")
	}
	if trusted(value, "other") || trusted(value, "") || trusted(value, "   ") {
		t.Fatal("cookie of another name accepted")
	}
	body, sig, _ := strings.Cut(strings.TrimPrefix(value, devicePrefix), ".")
	for _, bad := range []string{"", "v1.", value + "x", devicePrefix + body + "." + sig[:len(sig)-2] + "AA", "v2." + body + "." + sig,
		devicePrefix + body + "x." + sig, strings.Repeat("a", maxDeviceBytes+1)} {
		if trusted(bad, "owner") {
			t.Errorf("tampered cookie %q accepted", bad)
		}
	}
	// A cookie signed with another key is refused.
	ring, _ := keyring.Open([]byte("other"), bytes.Repeat([]byte{2}, keyring.MaterialSize))
	foreign := &Devices{MAC: ring, Cookie: testDeviceCookie{}, Accounts: e.flow.Accounts, Now: e.clock.now}
	w = httptest.NewRecorder()
	foreign.Remember(w, acc, DeviceLocal, "owner")
	if trusted(w.Result().Cookies()[0].Value, "owner") {
		t.Fatal("cookie of another installation accepted")
	}
	// Expiry.
	e.clock.add(DeviceMaxAge + time.Second)
	if trusted(value, "owner") {
		t.Fatal("expired cookie accepted")
	}
	e.clock.add(-DeviceMaxAge)
	if !trusted(value, "owner") {
		t.Fatal("cookie refused inside its lifetime")
	}
	// A password change, lock or factor reset raises the generation.
	if err := e.flow.DB.Write(t.Context(), func(tx *store.Tx) error {
		_, err := e.flow.Accounts.PasswordChangedTx(t.Context(), tx, acc.ID, "h:new")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if trusted(value, "owner") {
		t.Fatal("cookie of an old generation accepted")
	}
	// A locked account's cookie is refused.
	w = httptest.NewRecorder()
	acc, _ = e.flow.Accounts.Get(t.Context(), acc.ID)
	d.Remember(w, acc, DeviceLocal, "owner")
	fresh := w.Result().Cookies()[0].Value
	if err := e.flow.DB.Write(t.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE accounts_users SET is_locked = 1 WHERE id = ?`, acc.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if trusted(fresh, "owner") {
		t.Fatal("cookie of a locked account accepted")
	}
	// Without Devices the flow works as before.
	var none *Devices
	none.Remember(httptest.NewRecorder(), acc, DeviceLocal, "owner")
	if nonce, _ := none.Trusted(httptest.NewRequest("POST", "/", nil), DeviceLocal, "owner"); nonce != "" {
		t.Fatal("nil Devices trusted a browser")
	}
}

func FuzzDeviceCookie(f *testing.F) {
	ring, _ := keyring.Open([]byte("fuzz"), bytes.Repeat([]byte{3}, keyring.MaterialSize))
	d := &Devices{MAC: ring, Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	f.Add(d.encode(devicePayload{Username: "u", UserID: 1, Nonce: "n", Issued: 1_800_000_000}))
	f.Add("v1.e30.")
	f.Add("v1..")
	f.Fuzz(func(t *testing.T, v string) {
		p, ok := d.decode(v)
		if ok && (p.UserID <= 0 || p.Nonce == "" || p.Username == "") {
			t.Fatalf("decoded an incomplete payload %+v", p)
		}
		if ok && d.encode(p) == "" {
			t.Fatal("re-encode failed")
		}
	})
}

// A session renewal after an account-wide change keeps the browser
// known: its cookie is reissued under the new generation, while a copy
// of the old cookie no longer counts (reissue_device).
func TestRenewAfterReissuesTheKnownDevice(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	acc := e.createUser(t, "owner", "rightpass1")
	uid := acc.ID
	var got error
	e.externalRoutes(&uid, func(context.Context, *store.Tx) error { return nil }, &got)
	owner := e.browser()
	owner.do("POST", "/login", creds("owner", "rightpass1"))
	old := owner.cookies["session_device"]
	if old == "" {
		t.Fatal("no known-device cookie")
	}
	if rec := owner.do("POST", "/test/renew", nil); rec.Code != http.StatusOK {
		t.Fatalf("renew: %d %v", rec.Code, got)
	}
	fresh := owner.cookies["session_device"]
	trusted := func(v string) bool {
		r := httptest.NewRequest("POST", "/login", nil)
		r.AddCookie(&http.Cookie{Name: "session_device", Value: v})
		nonce, _ := e.flow.Devices.Trusted(r, DeviceLocal, "owner")
		return nonce != ""
	}
	if fresh == old || !trusted(fresh) || trusted(old) {
		t.Fatalf("cookie not reissued: fresh %v old %v", trusted(fresh), trusted(old))
	}
	if e.flow.Devices.Presented(httptest.NewRequest("GET", "/", nil), uid) != (KnownDevice{}) {
		t.Fatal("a request without cookie presented a device")
	}

	// A browser without cookie gets none.
	other := e.browser()
	other.do("POST", "/login", creds("owner", "rightpass1"))
	delete(other.cookies, "session_device")
	other.do("POST", "/test/renew", nil)
	if other.cookies["session_device"] != "" {
		t.Fatal("renewal issued a cookie to a browser without one")
	}
}

// A password change raises the generation, which voids every known-device
// cookie; the browser that changed the password stays signed in and gets
// its cookie back, so a sender spread over many sources cannot keep the
// owner out of it afterwards.
func TestPasswordChangeReissuesTheKnownDevice(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	e.createUser(t, "owner", "rightpass1")
	owner := e.browser()
	owner.do("POST", "/login", creds("owner", "rightpass1"))
	before := owner.cookies["session_device"]
	if !signedIn(owner) || before == "" {
		t.Fatal("no known-device cookie")
	}
	rec := owner.do("POST", "/change-password", url.Values{"current_password": {"rightpass1"},
		"new_password": {"rightpass2"}, "confirm_password": {"rightpass2"}})
	if rec.Code != 302 || !signedIn(owner) {
		t.Fatalf("password change: %d", rec.Code)
	}
	if owner.cookies["session_device"] == before {
		t.Fatal("known-device cookie not reissued")
	}
	owner.do("POST", "/logout", nil)
	for i := range 4 {
		e.browser().from(10+i).do("POST", "/login", creds("owner", "wrong"))
	}
	owner.from(30).do("POST", "/login", creds("owner", "rightpass2"))
	if !signedIn(owner) {
		t.Fatalf("the browser that changed the password lost its known-device exemption (limited=%v)", limited(e))
	}
}

// Cookies of 3.5.2 carry no sign-in route. They count for the route of
// their account's manager and only for that account's own name, and the
// next successful sign-in binds them to the route; nobody is signed out.
func TestKnownDeviceCookieWithoutRoute(t *testing.T) {
	t.Parallel()
	e := newDeviceEnv(t)
	acc := e.createUser(t, "owner", "rightpass1")
	e.createUser(t, "other", "rightpass1")
	d := e.flow.Devices
	legacy := d.encode(devicePayload{Username: d.UsernameDigest("owner"), UserID: acc.ID, Gen: acc.AuthGeneration,
		Nonce: "legacy-nonce", Issued: e.clock.now().Unix()})
	trusted := func(v, method, name string) bool {
		r := httptest.NewRequest("POST", "/login", nil)
		r.AddCookie(&http.Cookie{Name: "session_device", Value: v})
		nonce, _ := d.Trusted(r, method, name)
		return nonce != ""
	}
	if !trusted(legacy, DeviceLocal, "owner") {
		t.Fatal("cookie of 3.5.2 refused at the route of its account")
	}
	if trusted(legacy, DeviceLDAP, "owner") {
		t.Fatal("cookie of a local account accepted at the directory sign-in")
	}
	// A cookie whose name digest is not the name of its own account.
	foreign := d.encode(devicePayload{Username: d.UsernameDigest("other"), UserID: acc.ID, Gen: acc.AuthGeneration,
		Nonce: "n", Issued: e.clock.now().Unix(), Method: DeviceLocal})
	if trusted(foreign, DeviceLocal, "other") {
		t.Fatal("cookie of one local account accepted for another")
	}
	owner := e.browser()
	owner.cookies["session_device"] = legacy
	owner.do("POST", "/login", creds("owner", "rightpass1"))
	rebound, ok := d.decode(owner.cookies["session_device"])
	if !signedIn(owner) || !ok || rebound.Method != DeviceLocal {
		t.Fatalf("cookie not bound to the route at the next sign-in: %+v", rebound)
	}
}
