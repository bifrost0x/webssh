package main

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	json "encoding/json/v2"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/files/local"
)

func writeLocalSources(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "local-sources.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// An invalid LOCAL_SOURCES_FILE stops the start with its reason.
func TestLocalSourcesFileInvalidStopsStart(t *testing.T) {
	p := writeLocalSources(t, `{"sources": [{"id": "a", "path": "relative", "roles": ["admin"]}]}`)
	_, err := openSystem(t.Context(), bootInput{lookup: lookupMap(map[string]string{
		"DATA_DIR": filepath.Join(t.TempDir(), "data"), "SECRET_KEY": "system-test-secret-0123456789abcdef",
		"LOCAL_SOURCES_FILE": p,
	}), log: slog.New(slog.DiscardHandler), stopping: func() bool { return false }, fastHashing: true})
	if err == nil || !strings.Contains(err.Error(), "LOCAL_SOURCES_FILE") || !strings.Contains(err.Error(), `"path"`) {
		t.Fatalf("start: %v", err)
	}
}

// The configured sources are wired: listed names are reserved against
// registration, the admin view reports each state, and a source on
// DATA_DIR is blocked.
func TestLocalSourcesWired(t *testing.T) {
	share := t.TempDir()
	if err := os.WriteFile(filepath.Join(share, local.DefaultMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(t.TempDir(), "data")
	p := writeLocalSources(t, `{"sources": [
		{"id": "share", "path": "`+share+`", "mode": "read-write", "users": ["alice"], "roles": ["admin"]},
		{"id": "data", "path": "`+data+`", "require_marker": false, "roles": ["admin"]}]}`)
	sys, ts := openTestSystem(t, map[string]string{"DATA_DIR": data, "LOCAL_SOURCES_FILE": p, "REGISTRATION_ENABLED": "true"})
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "boss", Password: "password1", FirstOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "Alice", Password: "password1"}); err == nil {
		t.Fatal("a name listed in LOCAL_SOURCES_FILE was registered")
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "alice", Password: "password1", ByAdmin: true}); err != nil {
		t.Fatal(err)
	}
	c := signIn(t, ts.URL, "boss", "password1")
	status, body := apiCall(t, c, ts.URL, http.MethodGet, "/admin/api/local-sources", nil, "")
	var out struct {
		Configured bool `json:"configured"`
		Sources    []struct {
			ID    string `json:"id"`
			State string `json:"state"`
			Mode  string `json:"mode"`
		} `json:"sources"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("status %d %s", status, body)
	}
	if !out.Configured || len(out.Sources) != 2 || out.Sources[0].State != "ready" || out.Sources[0].Mode != "read-write" ||
		out.Sources[1].State != "blocked" {
		t.Fatalf("sources %s", body)
	}
	// Users without the admin role get no view.
	alice := signIn(t, ts.URL, "alice", "password1")
	if status, _ := apiCall(t, alice, ts.URL, http.MethodGet, "/admin/api/local-sources", nil, ""); status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("non-admin status %d", status)
	}
}
