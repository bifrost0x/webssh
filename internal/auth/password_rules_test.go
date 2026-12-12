package auth

import (
	"net/url"
	"testing"
)

// The change form names the rule a new password breaks instead of
// reporting every refusal as too long.
func TestChangePasswordNamesTheBrokenRule(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	e.createUser(t, "alice", "fixture-pw1")
	b := e.browser()
	b.do("POST", "/login", creds("alice", "fixture-pw1"))
	for next, want := range map[string]string{
		"qwerty123": "New password is too common. Choose one that is harder to guess.",
		"ALICE-1":     "New password must be at least 8 characters",
		"Alice":       "New password must be at least 8 characters",
	} {
		b.do("POST", "/change-password", url.Values{"current_password": {"fixture-pw1"}, "new_password": {next}, "confirm_password": {next}})
		if got := e.pages.last(); got.page != "change_password" || got.form.Flashes[0].Message != want {
			t.Errorf("%s: %+v", next, got)
		}
	}
}

func TestChangePasswordRefusesTheUsername(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	e.createUser(t, "carol_admin", "fixture-pw1")
	b := e.browser()
	b.do("POST", "/login", creds("carol_admin", "fixture-pw1"))
	b.do("POST", "/change-password", url.Values{"current_password": {"fixture-pw1"}, "new_password": {"Carol_Admin"}, "confirm_password": {"Carol_Admin"}})
	if got := e.pages.last(); got.page != "change_password" || got.form.Flashes[0].Message != "New password must not be the same as the username" {
		t.Fatalf("%+v", got)
	}
}

func TestRegistrationRefusesACommonPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	b := e.browser()
	rec := b.do("POST", "/register", url.Values{"username": {"first"}, "password": {"12345678"}, "confirm_password": {"12345678"}})
	if got := e.pages.last(); got.page != "register" || len(got.form.Flashes) == 0 || got.form.Flashes[0].Message != "Password is too common. Choose one that is harder to guess." {
		t.Fatalf("%d %+v", rec.Code, got)
	}
}
