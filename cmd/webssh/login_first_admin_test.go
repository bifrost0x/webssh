package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/accounts"
)

// With the bootstrap registration off and no account, the sign-in page
// offers no registration, which would be refused, and names webssh
// create-admin; once an account exists it offers registration again.
func TestLoginPageWithoutAccountsNamesCreateAdmin(t *testing.T) {
	sys, ts := openTestSystem(t, map[string]string{"BOOTSTRAP_REGISTRATION_ENABLED": "false", "REGISTRATION_ENABLED": "true"})
	anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, body := get(t, anon, ts.URL+"/login")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, `data-i18n="auth.registerHere"`) || !strings.Contains(body, "webssh create-admin") {
		t.Fatalf("login page without accounts: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := get(t, anon, ts.URL+"/register"); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("register page without accounts: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "admin1", Password: "password-admin1"}); err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, anon, ts.URL+"/login"); !strings.Contains(body, `data-i18n="auth.registerHere"`) || strings.Contains(body, "auth.createAdminFirst") {
		t.Fatalf("login page with an account:\n%s", body)
	}
}

// The sign-in page carries a checked next= into every sign-in path: the
// forms, the provider links and, for the passkey, the page itself. An
// open redirect target is dropped.
func TestLoginPageCarriesNext(t *testing.T) {
	sys, ts := openTestSystem(t, nil)
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "admin1", Password: "password-admin1"}); err != nil {
		t.Fatal(err)
	}
	anon := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, body := get(t, anon, ts.URL+"/login?next=%2Fsettings%3Ftab%3Dkeys")
	for _, want := range []string{
		`action="/login?next=%2fsettings%3ftab%3dkeys"`,
		`data-login-continuation="/settings?tab=keys"`,
	} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(want)) {
			t.Errorf("missing %s", want)
		}
	}
	_, body = get(t, anon, ts.URL+"/login?next=%2F%2Fevil.example")
	if strings.Contains(body, "evil.example") || strings.Contains(body, "data-login-continuation") || strings.Contains(body, `/login?next=`) {
		t.Fatal("open redirect target carried into the page")
	}
}
