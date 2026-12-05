package local

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// A folder the process cannot search could be an alias of DATA_DIR that
// hides its content. Only that folder and the folders above it could hold
// DATA_DIR: they cannot be renamed, removed or changed, every other folder
// can, as a source on the root of a file system with lost+found needs.
func TestDiscoveryUnsearchableFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	f := newFixture(t, false)
	for _, d := range []string{"mnt/lost+found", "mnt/photos/2026", "sibling/inner"} {
		must(t, os.MkdirAll(filepath.Join(f.root, d), 0o755))
	}
	locked := filepath.Join(f.root, "mnt", "lost+found")
	must(t, os.Chmod(locked, 0o200))
	defer os.Chmod(locked, 0o755)
	logs := logged(f)
	b := f.open(t)
	st := f.src.Status()
	if f.src.scan.result != scanPartial || st.State != StatePartial || st.Reason != reasonUnread ||
		st.Folder != "mnt/lost+found" || !strings.Contains(logs.String(), "except folders WebSSH cannot read") {
		t.Fatalf("scan %d %+v, status %+v\n%s", f.src.scan.result, f.src.scan.report, st, logs.String())
	}
	if n := f.src.Descriptor().Notice; n != "local_partly_checked" {
		t.Fatalf("notice %q", n)
	}
	ctx := context.Background()
	for _, dir := range []string{"/mnt/lost+found", "/mnt"} {
		for what, err := range map[string]error{
			"rename": b.Rename(ctx, dir, "/moved"),
			"chmod":  b.Chmod(ctx, dir, 0o700),
			"remove": b.Remove(ctx, dir, true, files.Budget{}),
		} {
			if err != errHidesUnread && err != errUncheckable {
				t.Errorf("%s of %s: %v, want a refusal", what, dir, err)
			}
		}
	}
	must(t, b.Rename(ctx, "/mnt/photos", "/mnt/pictures"))
	must(t, b.Chmod(ctx, "/mnt/pictures/2026", 0o700))
	must(t, b.Rename(ctx, "/sibling", "/sibling2"))
	must(t, b.Remove(ctx, "/sibling2", true, files.Budget{}))
	must(t, b.Mkdir(ctx, "/new-folder"))
	must(t, b.Remove(ctx, "/new-folder", false, files.Budget{}))
	if _, err := os.Stat(filepath.Join(f.root, "mnt")); err != nil {
		t.Fatalf("the parent of the unread folder changed: %v", err)
	}
}

// Above maxUnreadFolders, or with a bound reached as well, the source is
// not searched at all and no folder in it can be changed.
func TestDiscoveryUnreadFoldersBeyondTheBound(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	lowered(t, &maxUnreadFolders, 1)
	f := newFixture(t, false)
	for _, d := range []string{"a", "b", "c"} {
		must(t, os.Mkdir(filepath.Join(f.root, d), 0o755))
	}
	for _, d := range []string{"a", "b"} {
		must(t, os.Chmod(filepath.Join(f.root, d), 0o200))
		defer os.Chmod(filepath.Join(f.root, d), 0o755)
	}
	b := f.open(t)
	if st := f.src.Status(); f.src.scan.result != scanIncomplete || st.State != StateUnverified || st.Reason != reasonUnread {
		t.Fatalf("scan %d, status %+v", f.src.scan.result, st)
	}
	if n := f.src.Descriptor().Notice; n != "local_unverified" {
		t.Fatalf("notice %q", n)
	}
	refusesFolderChanges(t, b, "/c")
}

// A scan that stops at its folder limit still blocks every folder change,
// also when an unread folder was met before.
func TestDiscoveryLimitWithUnreadFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	lowered(t, &scanMaxDirs, 3)
	f := newFixture(t, false)
	for _, d := range []string{"a", "b", "c", "d"} {
		must(t, os.Mkdir(filepath.Join(f.root, d), 0o755))
	}
	must(t, os.Chmod(filepath.Join(f.root, "a"), 0o200))
	defer os.Chmod(filepath.Join(f.root, "a"), 0o755)
	b := f.open(t)
	if st := f.src.Status(); st.State != StateUnverified || st.Reason != reasonFolders {
		t.Fatalf("status %+v", st)
	}
	refusesFolderChanges(t, b, "/d")
}
