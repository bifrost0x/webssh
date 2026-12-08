package backup

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The online backup works below one namespace of BACKUP_TEMP_DIR: the
// operation directories, and beside them the extraction of a Python
// archive (stageLegacy "legacy-*", InspectLegacy "inspect-*") and the
// database copies of a Go archive (".webssh-backup-inspect-*",
// ".webssh-backup-verify-*"). A process that ends during a check or a
// restore leaves them behind, a Python extraction with data/secret_key;
// the next start removes them. The instance marker, finished archives and
// the work of an offline command stay.
func TestStartRemovesWorkLeftovers(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"operation-x", "legacy-1", "inspect-2", ".webssh-backup-inspect-3", ".webssh-backup-verify-4"} {
		if err := os.MkdirAll(filepath.Join(root, dir, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "data", "secret_key"), []byte("archived-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keep := []string{".webssh-instance", "cli-1", "webssh-backup-20261207T000000Z.tar"}
	for _, name := range keep {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The directory of a command that was killed goes after a day; a
	// younger one may belong to a running command.
	for dir, age := range map[string]time.Duration{"cli-2": 25 * time.Hour, "cli-3": time.Hour} {
		path := filepath.Join(root, dir)
		if err := os.MkdirAll(filepath.Join(path, "inspect-1"), 0o700); err != nil {
			t.Fatal(err)
		}
		changed := time.Now().Add(-age)
		if err := os.Chtimes(path, changed, changed); err != nil {
			t.Fatal(err)
		}
	}
	keep = slices.Insert(keep, 2, "cli-3")
	if _, err := NewOperations(root, time.Minute, time.Minute); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, keep) {
		t.Errorf("after the start: %q, want %q", names, keep)
	}
}
