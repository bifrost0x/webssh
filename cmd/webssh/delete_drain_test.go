package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/store"
)

// heldAnswer keeps a handler running: its answer waits for release.
type heldAnswer struct {
	*httptest.ResponseRecorder
	reached, release chan struct{}
}

func (h heldAnswer) WriteHeader(status int) {
	close(h.reached)
	<-h.release
	h.ResponseRecorder.WriteHeader(status)
}

// The deletion of an account waits for a request of it whose handler is
// still running, so its row is copied and removed with the account
// instead of staying behind for a deleted id.
func TestDeletionDrainsRequestsOfTheAccount(t *testing.T) {
	sys, ts := openTestSystem(t, map[string]string{"ADMIN_PANEL_ENABLED": "true"})
	admin := signUp(t, ts.URL, "admin1", "first-password-1")
	bobAcc, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "bob", Password: "bob-password-1", ByAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	bob := signIn(t, ts.URL, "bob", "bob-password-1")
	_, page := get(t, bob, ts.URL+"/security")
	m := csrfMeta.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF meta tag on /security")
	}
	presets := func() int {
		t.Helper()
		var rows int
		if err := sys.db.Read(t.Context(), func(tx *store.Tx) error {
			return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM hosts_workspace_presets WHERE user_id = ?`, bobAcc.ID).Scan(&rows)
		}); err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// bob saves presets; the handler has stored them and is not done yet.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, ts.URL+"/api/account/workspace-presets",
		strings.NewReader(`{"presets":[{"id":"p1","name":"One","layout":1,"profile_ids":[]}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("X-CSRFToken", m[1])
	base, _ := url.Parse(ts.URL)
	for _, c := range bob.Jar.Cookies(base) {
		req.AddCookie(c)
	}
	answer := heldAnswer{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		sys.handler().ServeHTTP(answer, req)
	}()
	select {
	case <-answer.reached:
	case <-time.After(10 * time.Second):
		t.Fatal("the save did not answer")
	}
	if n := presets(); n != 1 {
		close(answer.release)
		t.Fatalf("%d preset rows after the save", n)
	}

	grant := adminGrant(t, admin, ts.URL, "user.manage", strconv.FormatInt(bobAcc.ID, 10)+":delete", "first-password-1")
	deleted := make(chan int, 1)
	go func() {
		status, _ := apiCall(t, admin, ts.URL, http.MethodPost, "/admin/api/users/"+strconv.FormatInt(bobAcc.ID, 10)+"/delete", nil, grant)
		deleted <- status
	}()
	select {
	case status := <-deleted:
		close(answer.release)
		t.Fatalf("the deletion finished with %d while a request of the account was running", status)
	case <-time.After(500 * time.Millisecond):
	}
	close(answer.release)
	<-saved
	if answer.Code != http.StatusOK {
		t.Fatalf("save: %d %s", answer.Code, answer.Body)
	}
	if status := <-deleted; status != http.StatusOK {
		t.Fatalf("delete: %d", status)
	}
	if n := presets(); n != 0 {
		t.Fatalf("%d preset rows of the deleted account remain", n)
	}
	// Nothing of the deleted id is admitted afterwards.
	if _, err := sys.accounts.Gate.Enter(bobAcc.ID); err == nil {
		t.Fatal("the deleted id is admitted again")
	}
}
