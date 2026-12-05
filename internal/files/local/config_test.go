package local

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
)

func TestParseValid(t *testing.T) {
	defs, err := Parse([]byte(`{"sources": [
		{"id": "media", "path": "/srv/media", "users": ["alice", "ldap:Bob"], "roles": ["admin"]},
		{"id": "drop", "name": "Drop box", "path": "/srv/drop/", "mode": "read-write", "marker": ".mounted",
		 "users": ["github:carol"], "max_operations": 4, "operation_timeout_seconds": 90,
		 "file_mode": "0640", "dir_mode": "0750"},
		{"id": "nomark", "path": "/srv/x", "require_marker": false, "roles": ["user"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	m := defs[0]
	if !m.ReadOnly || m.Name != "media" || m.Marker != DefaultMarker || m.MaxOperations != defaultMaxOperations ||
		m.OperationTimeout != defaultOperationTimeout || m.FileMode != 0 {
		t.Fatalf("defaults: %+v", m)
	}
	d := defs[1]
	if d.ReadOnly || d.Path != "/srv/drop" || d.Marker != ".mounted" || d.MaxOperations != 4 ||
		d.OperationTimeout != 90*time.Second || d.FileMode != 0o640 || d.DirMode != 0o750 {
		t.Fatalf("explicit: %+v", d)
	}
	if defs[2].Marker != "" {
		t.Fatal("require_marker false kept a marker")
	}
}

func TestParseRefuses(t *testing.T) {
	cases := map[string]string{
		"unknown member":    `{"sources": [{"id": "a", "path": "/a", "roles": ["user"], "readonly": true}]}`,
		"unknown top-level": `{"sources": [], "extra": 1}`,
		"duplicate id":      `{"sources": [{"id": "a", "path": "/a", "roles": ["user"]}, {"id": "A", "path": "/b", "roles": ["user"]}]}`,
		"bad id":            `{"sources": [{"id": "-a", "path": "/a", "roles": ["user"]}]}`,
		"relative path":     `{"sources": [{"id": "a", "path": "srv/a", "roles": ["user"]}]}`,
		"bad mode":          `{"sources": [{"id": "a", "path": "/a", "mode": "rw", "roles": ["user"]}]}`,
		"nobody":            `{"sources": [{"id": "a", "path": "/a"}]}`,
		"bad role":          `{"sources": [{"id": "a", "path": "/a", "roles": ["*"]}]}`,
		"bad prefix":        `{"sources": [{"id": "a", "path": "/a", "users": ["oidc:x"]}]}`,
		"blank user":        `{"sources": [{"id": "a", "path": "/a", "users": [""]}]}`,
		"marker path":       `{"sources": [{"id": "a", "path": "/a", "marker": "x/y", "roles": ["user"]}]}`,
		"marker but off":    `{"sources": [{"id": "a", "path": "/a", "marker": "m", "require_marker": false, "roles": ["user"]}]}`,
		"setgid mode":       `{"sources": [{"id": "a", "path": "/a", "dir_mode": "2770", "roles": ["user"]}]}`,
		"decimal mode":      `{"sources": [{"id": "a", "path": "/a", "file_mode": "0698", "roles": ["user"]}]}`,
		"zero file mode":    `{"sources": [{"id": "a", "path": "/a", "file_mode": "0000", "roles": ["user"]}]}`,
		"zero dir mode":     `{"sources": [{"id": "a", "path": "/a", "dir_mode": "0", "roles": ["user"]}]}`,
		"too many ops":      `{"sources": [{"id": "a", "path": "/a", "max_operations": 65, "roles": ["user"]}]}`,
		"timeout":           `{"sources": [{"id": "a", "path": "/a", "operation_timeout_seconds": 601, "roles": ["user"]}]}`,
		"timeout overflow":  `{"sources": [{"id": "a", "path": "/a", "operation_timeout_seconds": 9223372037, "roles": ["user"]}]}`,
		"timeout wraps":     `{"sources": [{"id": "a", "path": "/a", "operation_timeout_seconds": 18446744074, "roles": ["user"]}]}`,
		"control in name":   `{"sources": [{"id": "a", "name": "a\u0007", "path": "/a", "roles": ["user"]}]}`,
		"duplicate member":  `{"sources": [{"id": "a", "id": "b", "path": "/a", "roles": ["user"]}]}`,
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "local-sources.json")
	writeFile(t, p, `{"sources": [{"id": "a", "path": "/a", "roles": ["user"]}]}`)
	if _, err := LoadFile(p); err != nil {
		t.Fatal(err)
	}
	must(t, os.Chmod(p, 0o666))
	if _, err := LoadFile(p); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("world-writable file: %v", err)
	}
	if _, err := LoadFile("relative.json"); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestGrants(t *testing.T) {
	defs, err := Parse([]byte(`{"sources": [
		{"id": "a", "path": "/a", "users": ["Alice", "ldap:bob", "github:carol"]},
		{"id": "b", "path": "/b", "roles": ["admin"]},
		{"id": "c", "path": "/c", "roles": ["user"]}
	]}`))
	must(t, err)
	g := defs[0].Grants
	cases := []struct {
		acc  Account
		want bool
	}{
		{Account{Name: "alice"}, true},
		{Account{Name: "ALICE"}, true},
		{Account{Name: "alice", Managed: accounts.ManagedLDAP}, false},
		{Account{Name: "bob"}, false},
		{Account{Name: "bob", Managed: accounts.ManagedLDAP}, true},
		{Account{Name: "carol", Managed: accounts.ManagedGitHub}, true},
		{Account{Name: "carol", Managed: accounts.ManagedLDAP}, false},
		{Account{Name: "mallory", Admin: true}, false},
		{Account{}, false},
	}
	for _, c := range cases {
		if got := g.Allows(c.acc); got != c.want {
			t.Errorf("%+v: %v, want %v", c.acc, got, c.want)
		}
	}
	if !defs[1].Grants.Allows(Account{Name: "x", Admin: true}) || defs[1].Grants.Allows(Account{Name: "x"}) {
		t.Error("role admin")
	}
	if !defs[2].Grants.Allows(Account{Name: "x"}) {
		t.Error("role user")
	}
	// Only local names are reserved against registration.
	if !Reserves(defs, "alice") || !Reserves(defs, "ALICE") || Reserves(defs, "bob") || Reserves(defs, "carol") {
		t.Error("reservation")
	}
}
