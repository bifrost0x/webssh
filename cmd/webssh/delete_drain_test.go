package main

import (
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/store"
)

// A request the account started before its deletion cannot write after
// the deletion: the deletion waits for it, so its row is copied and
// removed with the account instead of staying behind for a deleted id.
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

	// bob saves presets with a body that arrives slowly.
	body, feed := io.Pipe()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, ts.URL+"/api/account/workspace-presets", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("X-CSRFToken", m[1])
	saved := make(chan int, 1)
	go func() {
		resp, err := bob.Do(req)
		if err != nil {
			saved <- -1
			return
		}
		resp.Body.Close()
		saved <- resp.StatusCode
	}()
	if _, err := feed.Write([]byte(`{"presets":[{"id":"p1","name":"One",`)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the edge has admitted the request and reads its body

	grant := adminGrant(t, admin, ts.URL, "user.manage", strconv.FormatInt(bobAcc.ID, 10)+":delete", "first-password-1")
	deleted := make(chan int, 1)
	go func() {
		status, _ := apiCall(t, admin, ts.URL, http.MethodPost, "/admin/api/users/"+strconv.FormatInt(bobAcc.ID, 10)+"/delete", nil, grant)
		deleted <- status
	}()
	select {
	case status := <-deleted:
		t.Fatalf("the deletion finished with %d while a request of the account was running", status)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := feed.Write([]byte(`"layout":1,"profile_ids":[]}]}`)); err != nil {
		t.Fatal(err)
	}
	feed.Close()
	if status := <-saved; status != http.StatusOK {
		t.Fatalf("save: %d", status)
	}
	if status := <-deleted; status != http.StatusOK {
		t.Fatalf("delete: %d", status)
	}
	var rows int
	if err := sys.db.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM hosts_workspace_presets WHERE user_id = ?`, bobAcc.ID).Scan(&rows)
	}); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d preset rows of the deleted account remain", rows)
	}
	// Nothing of the deleted id is admitted afterwards.
	if _, err := sys.accounts.Gate.Enter(bobAcc.ID); err == nil {
		t.Fatal("the deleted id is admitted again")
	}
}
