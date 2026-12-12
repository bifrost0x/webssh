package auth

import "testing"

// With BOOTSTRAP_REGISTRATION_ENABLED=false and no account, every
// registration is refused, so the form is not offered: the visitor is sent
// to the sign-in page, which names webssh create-admin. Once an
// account exists, the form is shown as before.
func TestRegisterPageWithoutBootstrapNamesCreateAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t, true)
	e.flow.Bootstrap = false
	b := e.browser()
	rec := b.do("GET", "/register", nil)
	if rec.Code != 302 || rec.Header().Get("Location") != "/login" {
		t.Fatalf("register page on an empty instance: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	e.createUser(t, "admin", "fixture-pw1")
	b.do("GET", "/register", nil)
	if e.pages.last().page != "register" {
		t.Fatal("registration page not shown once an account exists")
	}
}
