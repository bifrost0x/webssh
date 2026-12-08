package main

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/store"
)

// heldRequest starts a POST whose last body byte is missing. finish sends
// it and returns the status.
func heldRequest(t *testing.T, c *http.Client, base, path, body, grant string) (finish func() int) {
	t.Helper()
	_, page := get(t, c, base+"/security")
	m := csrfMeta.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF meta tag on /security")
	}
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+path, pr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", base)
	req.Header.Set("X-CSRFToken", m[1])
	req.Header.Set(accounts.StepUpHeader, grant)
	status := make(chan int, 1)
	go func() {
		resp, err := c.Do(req)
		if err != nil {
			status <- -1
			return
		}
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	if _, err := pw.Write([]byte(body[:len(body)-1])); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the edge has admitted the request and reads its body
	return func() int {
		_, _ = pw.Write([]byte(body[len(body)-1:]))
		_ = pw.Close()
		return <-status
	}
}

func grantsOf(t *testing.T, sys *system, userID int64) int {
	t.Helper()
	var n int
	if err := sys.db.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM stepup_grants WHERE user_id = ?1) +
			(SELECT count(*) FROM stepup_intents WHERE user_id = ?1)`, userID).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// A request that was still sending its body when its administrator was
// locked or deleted does nothing: it neither unlocks the account nor
// leaves another administrator behind.
func TestHeldRequestEndsWithTheAccount(t *testing.T) {
	for _, action := range []string{"lock", "delete"} {
		t.Run(action, func(t *testing.T) {
			sys, ts := openTestSystem(t, map[string]string{"ADMIN_PANEL_ENABLED": "true"})
			admin := signUp(t, ts.URL, "admin1", "first-password-1")
			bobAcc, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "bob", Password: "bob-password-1", ByAdmin: true, Admin: true})
			if err != nil {
				t.Fatal(err)
			}
			carol, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "carol", Password: "carol-password-1", ByAdmin: true})
			if err != nil {
				t.Fatal(err)
			}
			bob := signIn(t, ts.URL, "bob", "bob-password-1")
			bobID, carolID := strconv.FormatInt(bobAcc.ID, 10), strconv.FormatInt(carol.ID, 10)
			unlock := heldRequest(t, bob, ts.URL, "/admin/api/users/"+bobID+"/unlock", "{}",
				adminGrant(t, bob, ts.URL, "user.manage", bobID+":unlock", "bob-password-1"))
			promote := heldRequest(t, bob, ts.URL, "/admin/api/users/"+carolID+"/promote", "{}",
				adminGrant(t, bob, ts.URL, "user.manage", carolID+":promote", "bob-password-1"))

			grant := adminGrant(t, admin, ts.URL, "user.manage", bobID+":"+action, "first-password-1")
			done := make(chan int, 1)
			go func() {
				status, _ := apiCall(t, admin, ts.URL, http.MethodPost, "/admin/api/users/"+bobID+"/"+action, nil, grant)
				done <- status
			}()
			deadline := time.Now().Add(10 * time.Second)
			for {
				if acc, err := sys.accounts.Get(t.Context(), bobAcc.ID); err != nil || acc.IsLocked {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("bob was not locked")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n := grantsOf(t, sys, bobAcc.ID); n != 0 {
				t.Errorf("%d step-up grants survived", n)
			}
			if status := unlock(); status != http.StatusUnauthorized {
				t.Errorf("held unlock: %d", status)
			}
			if status := promote(); status != http.StatusUnauthorized {
				t.Errorf("held promotion: %d", status)
			}
			if status := <-done; status != http.StatusOK {
				t.Fatalf("%s: %d", action, status)
			}
			if acc, err := sys.accounts.Get(t.Context(), bobAcc.ID); err == nil && !acc.IsLocked {
				t.Error("bob is unlocked again")
			}
			if acc, err := sys.accounts.Get(t.Context(), carol.ID); err != nil || acc.IsAdmin {
				t.Errorf("carol: %+v %v", acc, err)
			}
		})
	}
}

// After a password change an old session cannot finish a request it had
// begun, its step-up grants are gone, and the browser that changed the
// password stays signed in.
func TestHeldRequestEndsWithThePasswordChange(t *testing.T) {
	sys, ts := openTestSystem(t, map[string]string{"ADMIN_PANEL_ENABLED": "true"})
	owner := signUp(t, ts.URL, "admin1", "first-password-1")
	old := signIn(t, ts.URL, "admin1", "first-password-1")
	adminGrant(t, old, ts.URL, "user.manage", "1:unlock", "first-password-1")
	if grantsOf(t, sys, 1) == 0 {
		t.Fatal("the old session holds no grant")
	}
	held := heldRequest(t, old, ts.URL, "/api/webauthn/register/verify", "{}", "")
	heldOwn := heldRequest(t, owner, ts.URL, "/api/account/sessions/revoke", "{}", "")

	_, page := get(t, owner, ts.URL+"/change-password")
	m := csrfField.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on /change-password")
	}
	form := url.Values{"current_password": {"first-password-1"}, "new_password": {"second-password-2"},
		"confirm_password": {"second-password-2"}, "csrf_token": {m[1]}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/change-password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", ts.URL)
	resp, err := owner.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := grantsOf(t, sys, 1); n != 0 {
		t.Errorf("%d step-up grants survived the password change", n)
	}
	if status := held(); status != http.StatusUnauthorized {
		t.Errorf("held registration of the old session: %d", status)
	}
	// A late refusal must not take the new session cookie away.
	if status := heldOwn(); status != http.StatusUnauthorized {
		t.Errorf("held request of the replaced session: %d", status)
	}
	if resp, _ := get(t, owner, ts.URL+"/api/account/sessions"); resp.StatusCode != http.StatusOK {
		t.Errorf("the browser that changed the password is signed out: %d", resp.StatusCode)
	}
}
