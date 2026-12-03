package local

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

func TestMarkerRequired(t *testing.T) {
	f := newFixture(t, false)
	marker := filepath.Join(f.root, DefaultMarker)
	must(t, os.Remove(marker))
	_, err := f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	if st := f.src.Status().State; st != StateMarkerMissing {
		t.Fatalf("state = %s", st)
	}
	// A link named like the marker is no marker.
	must(t, os.Symlink(filepath.Join(f.outside, "secret"), marker))
	_, err = f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	must(t, os.Remove(marker))
	// The marker appears later (the mount came up): the source opens.
	writeFile(t, marker, "")
	b := f.open(t)
	if _, err := write(b, "/x", "x", files.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if st := f.src.Status().State; st != StateReady {
		t.Fatalf("state = %s", st)
	}
}

func TestMarkerOff(t *testing.T) {
	f := newFixture(t, true)
	must(t, os.Remove(filepath.Join(f.root, DefaultMarker)))
	f.src.Def.Marker = ""
	f.open(t)
}

// TestOpenRootIsPinned plays a mount that disappears while the source is
// open: the directory is moved away and an empty one takes its path, as
// an unmounted mount point would. The open source keeps writing into the
// directory it opened, never into the empty one; the next open finds no
// marker and refuses.
func TestOpenRootIsPinned(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	moved := filepath.Join(f.base, "moved")
	must(t, os.Rename(f.root, moved))
	must(t, os.Mkdir(f.root, 0o755))
	// Reading stays on the directory that was opened.
	if _, err := b.Stat(context.Background(), "/", false); err != nil {
		t.Fatal(err)
	}
	// A change is refused: the path leads somewhere else now.
	_, err := write(b, "/after", "x", files.WriteOptions{})
	wantCode(t, err, fault.SourceUnavailable)
	if _, err := os.Stat(filepath.Join(moved, "after")); !os.IsNotExist(err) {
		t.Fatal("write reached the directory that is no longer at the path")
	}
	if entries, _ := os.ReadDir(f.root); len(entries) != 0 {
		t.Fatalf("write fell through into the empty mount point: %v", entries)
	}
	_, err = f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	if st := f.src.Status().State; st != StateMarkerMissing {
		t.Fatalf("state = %s", st)
	}
}

func TestMissingDirectory(t *testing.T) {
	f := newFixture(t, false)
	must(t, os.RemoveAll(f.root))
	_, err := f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	if st := f.src.Status().State; st != StateMissing {
		t.Fatalf("state = %s", st)
	}
}

func TestProtectedDirectories(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "srv", "webssh", "data")
	must(t, os.MkdirAll(filepath.Join(data, "keys"), 0o700))
	backup := filepath.Join(base, "backup-tmp")
	must(t, os.Mkdir(backup, 0o700))
	other := filepath.Join(base, "srv", "media")
	must(t, os.MkdirAll(other, 0o755))
	alias := filepath.Join(base, "alias")
	must(t, os.Symlink(filepath.Join(data, "keys"), alias))
	p := Protected{Trees: []string{data, backup}, System: DefaultSystem, Exact: DefaultExact}
	cases := []struct {
		path    string
		blocked bool
	}{
		{data, true},                           // DATA_DIR itself
		{filepath.Join(data, "keys"), true},    // inside
		{filepath.Join(base, "srv"), true},     // contains DATA_DIR
		{base, true},                           // contains both
		{backup, true},                         // BACKUP_TEMP_DIR
		{alias, true},                          // a path alias of a part of DATA_DIR
		{"/", true},                            // the file system root
		{"/etc", true},                         // a system directory
		{"/proc/self", true},                   // inside one
		{other, false},                         // a sibling
		{filepath.Join(base, "missing"), true}, // cannot be opened
	}
	for _, c := range cases {
		src := NewSource(Definition{ID: "x", Path: c.path, MaxOperations: 2, OperationTimeout: 5 * time.Second}, p)
		_, err := src.Open(context.Background())
		if blocked := err != nil; blocked != c.blocked {
			t.Errorf("%s: blocked = %v (%v), want %v", c.path, blocked, err, c.blocked)
		}
	}
	// A missing DATA_DIR fails closed.
	p.Trees = []string{filepath.Join(base, "nowhere")}
	src := NewSource(Definition{ID: "x", Path: other, MaxOperations: 2, OperationTimeout: 5 * time.Second}, p)
	if _, err := src.Open(context.Background()); err == nil {
		t.Fatal("opened without a data directory to compare against")
	}
	if st := src.Status().State; st != StateError {
		t.Fatalf("state = %s", st)
	}
}

// TestBindAliasOfDataDir needs a mount namespace (root in a container):
// a bind mount shows DATA_DIR under another path, which a path compare
// misses and the device and inode compare finds.
func TestBindAliasOfDataDir(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	must(t, os.MkdirAll(filepath.Join(data, "keys"), 0o700))
	for _, target := range []string{"whole", "part"} {
		must(t, os.Mkdir(filepath.Join(base, target), 0o755))
	}
	requireMount(t, bindMount(data, filepath.Join(base, "whole")))
	defer unmount(filepath.Join(base, "whole"))
	must(t, bindMount(filepath.Join(data, "keys"), filepath.Join(base, "part")))
	defer unmount(filepath.Join(base, "part"))
	p := Protected{Trees: []string{data}}
	for _, alias := range []string{"whole", "part"} {
		src := NewSource(Definition{ID: "x", Path: filepath.Join(base, alias), MaxOperations: 2, OperationTimeout: 5 * time.Second}, p)
		if _, err := src.Open(context.Background()); err == nil || src.Status().State != StateBlocked {
			t.Errorf("bind alias %s opened: %v", alias, err)
		}
	}
}

func TestNoAccessDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens every directory")
	}
	f := newFixture(t, false)
	must(t, os.Chmod(f.root, 0))
	defer os.Chmod(f.root, 0o755)
	_, err := f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	if st := f.src.Status().State; st != StateNoAccess {
		t.Fatalf("state = %s", st)
	}
}
