package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	json "encoding/json/v2"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/filestest"
	"github.com/bifrost0x/webssh/internal/files/local"
	"github.com/bifrost0x/webssh/internal/keyring"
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
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "boss", Password: "fixture-pw1", FirstOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "Alice", Password: "fixture-pw1"}); err == nil {
		t.Fatal("a name listed in LOCAL_SOURCES_FILE was registered")
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "alice", Password: "fixture-pw1", ByAdmin: true}); err != nil {
		t.Fatal(err)
	}
	c := signIn(t, ts.URL, "boss", "fixture-pw1")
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
	alice := signIn(t, ts.URL, "alice", "fixture-pw1")
	if status, _ := apiCall(t, alice, ts.URL, http.MethodGet, "/admin/api/local-sources", nil, ""); status != http.StatusForbidden && status != http.StatusNotFound {
		t.Fatalf("non-admin status %d", status)
	}
}

// The permission jobs work on a read-write local source: the owner of the
// root is the login account, and a change is tied to the inspected object.
func TestPermissionJobsOnLocalSource(t *testing.T) {
	root, data := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(root, local.DefaultMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := local.NewSource(local.Definition{ID: "s", Name: "S", Path: root, Marker: local.DefaultMarker, MaxOperations: 2,
		OperationTimeout: 10 * time.Second}, local.Protected{Trees: []string{data}})
	b, err := src.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	pb := permBackend{b}
	uid, err := pb.LoginUID(t.Context())
	if err != nil || int(uid) != os.Geteuid() {
		t.Fatalf("login uid %d, %v", uid, err)
	}
	want, err := pb.Lstat(t.Context(), "/f.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := pb.Chmod(t.Context(), "/f.txt", 0o600, want); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(filepath.Join(root, "f.txt")); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	// The object changed since it was inspected: refused.
	if err := pb.Chmod(t.Context(), "/f.txt", 0o644, want); err == nil {
		t.Fatal("changed an object that is no longer the inspected one")
	}
}

// A local source has no login account: the permission jobs take the
// process as the owner, whoever owns the directory the source shares (a
// root-owned share with folders of the WebSSH account in it).
func TestLocalPermissionJobsLoginIsTheProcess(t *testing.T) {
	pb := permBackend{processOwned{filestest.New()}}
	uid, err := pb.LoginUID(t.Context())
	if err != nil || uid != 4242 {
		t.Fatalf("login uid %d, %v", uid, err)
	}
}

// processOwned is a backend that names its login account itself, as a
// local source does.
type processOwned struct{ files.Backend }

func (processOwned) LoginUID(context.Context) (uint32, error) { return 4242, nil }

// A source shared with the role "user" while registration is open is
// named in a warning at the start; with registration closed, or with
// named accounts only, nothing is logged.
func TestLocalSourcesOpenGrantWarning(t *testing.T) {
	share := t.TempDir()
	if err := os.WriteFile(filepath.Join(share, local.DefaultMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, roles, registration string
		warn                      bool
	}{
		{"everyone, registration open", `"user"`, "true", true},
		{"everyone, registration closed", `"user"`, "false", false},
		{"admins, registration open", `"admin"`, "true", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeLocalSources(t, `{"sources": [{"id": "share", "path": "`+share+`", "roles": [`+tc.roles+`]}]}`)
			var logs bytes.Buffer
			sys, err := openSystem(t.Context(), bootInput{lookup: lookupMap(map[string]string{
				"DATA_DIR": filepath.Join(t.TempDir(), "data"), "SECRET_KEY": "system-test-secret-0123456789abcdef",
				"LOCAL_SOURCES_FILE": p, "REGISTRATION_ENABLED": tc.registration,
			}), log: slog.New(slog.NewTextHandler(&logs, nil)), stopping: func() bool { return false }, fastHashing: true})
			if err != nil {
				t.Fatal(err)
			}
			defer sys.close()
			warnOpenGrants(t.Context(), sys)
			got := strings.Contains(logs.String(), "registration is open") && strings.Contains(logs.String(), "source=share")
			if got != tc.warn {
				t.Fatalf("warning %v, want %v:\n%s", got, tc.warn, logs.String())
			}
		})
	}
}

// With sources configured, the start writes the instance marker into
// DATA_DIR/go (local.InstanceDir is keyring.GoDirName) and the same token into the backup directory of the
// installation; without sources nothing is written. Something else
// under the marker name stops the start with its path.
func TestLocalSourcesMarkInstance(t *testing.T) {
	share := t.TempDir()
	if err := os.WriteFile(filepath.Join(share, local.DefaultMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sources := writeLocalSources(t, `{"sources": [{"id": "share", "path": "`+share+`", "roles": ["admin"]}]}`)
	sys, _ := openTestSystem(t, map[string]string{"LOCAL_SOURCES_FILE": sources})
	if local.InstanceDir != keyring.GoDirName {
		t.Fatalf("instance folder %q", local.InstanceDir)
	}
	marker := filepath.Join(sys.cfg.DataDir, keyring.GoDirName, local.InstanceMarker)
	if _, err := os.Lstat(filepath.Join(sys.cfg.DataDir, local.InstanceMarker)); !os.IsNotExist(err) {
		t.Fatalf("marker at the top of DATA_DIR: %v", err)
	}
	info, err := os.Lstat(marker)
	if err != nil || info.Mode() != 0o600 {
		t.Fatalf("DATA_DIR marker %v, %v", info, err)
	}
	ns, err := backupNamespace(sys.cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := os.ReadFile(marker)
	if copied, err := os.ReadFile(filepath.Join(ns, local.InstanceMarker)); err != nil || !bytes.Equal(copied, token) {
		t.Fatalf("backup marker %q, %v", copied, err)
	}

	// The token changes at every start; a folder under the marker name in
	// the backup folder stops the start with its path.
	env := map[string]string{"DATA_DIR": filepath.Join(t.TempDir(), "data"), "SECRET_KEY": "system-test-secret-0123456789abcdef",
		"LOCAL_SOURCES_FILE": sources, "TMPDIR": t.TempDir()}
	start := func() (*system, error) {
		return openSystem(t.Context(), bootInput{lookup: lookupMap(env), log: slog.New(slog.DiscardHandler),
			stopping: func() bool { return false }, fastHashing: true})
	}
	var tokens [][]byte
	var blocker string
	for range 2 {
		s, err := start()
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := os.ReadFile(filepath.Join(s.cfg.DataDir, keyring.GoDirName, local.InstanceMarker))
		tokens = append(tokens, tok)
		ns, err := backupNamespace(s.cfg)
		if err != nil {
			t.Fatal(err)
		}
		blocker = filepath.Join(ns, local.InstanceMarker)
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(tokens[0], tokens[1]) || len(tokens[1]) != len(token) {
		t.Fatalf("token not rotated: %q", tokens)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := start(); err == nil || !strings.Contains(err.Error(), blocker) {
		t.Fatalf("start with a folder as backup marker: %v", err)
	}

	plain, _ := openTestSystem(t, nil)
	if _, err := os.Lstat(filepath.Join(plain.cfg.DataDir, keyring.GoDirName, local.InstanceMarker)); !os.IsNotExist(err) {
		t.Fatalf("marker without sources: %v", err)
	}

	data := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(data, keyring.GoDirName, local.InstanceMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = openSystem(t.Context(), bootInput{lookup: lookupMap(map[string]string{
		"DATA_DIR": data, "SECRET_KEY": "system-test-secret-0123456789abcdef", "LOCAL_SOURCES_FILE": sources,
		"TMPDIR": t.TempDir(),
	}), log: slog.New(slog.DiscardHandler), stopping: func() bool { return false }, fastHashing: true})
	if err == nil || !strings.Contains(err.Error(), local.InstanceMarker) {
		t.Fatalf("start with a folder as marker: %v", err)
	}
}
