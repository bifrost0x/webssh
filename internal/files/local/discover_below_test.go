package local

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/files"
)

// aliasBelow puts a folder holding the instance marker of DATA_DIR (an
// alias of it) two levels below dir.
func aliasBelow(t *testing.T, f *fixture, dir string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Join(f.root, dir, "sub", "inner"), 0o755))
	writeFile(t, filepath.Join(f.root, dir, "sub", "inner", InstanceMarker), readFile(t, filepath.Join(f.data, InstanceMarker)))
}

// A folder whose marker could not be read once during the scan counts as
// unread; the folders below it were never searched, so none of them can
// be changed afterwards, although the marker now reads.
func TestFolderBelowTransientUnreadIsLocked(t *testing.T) {
	f := newFixture(t, false)
	aliasBelow(t, f, "odd")
	writeFile(t, filepath.Join(f.root, "odd", InstanceMarker), strings.Repeat("0", tokenLen))
	must(t, os.Mkdir(filepath.Join(f.root, "free"), 0o755))
	must(t, os.Mkdir(filepath.Join(f.root, "odd", "sub", "other"), 0o755))
	calls := 0
	lowered(t, &readMarker, func(d int, st *unix.Stat_t) ([]byte, error) {
		if calls++; calls == 1 {
			return nil, unix.EIO
		}
		return readToken(d, st)
	})
	b := f.open(t)
	if f.src.scan.result != scanPartial {
		t.Fatalf("scan %d", f.src.scan.result)
	}
	ctx := context.Background()
	for what, err := range map[string]error{
		"rename": b.Rename(ctx, "/odd/sub", "/moved"),
		"chmod":  b.Chmod(ctx, "/odd/sub", 0o700),
		"deeper": b.Rename(ctx, "/odd/sub/other", "/moved2"),
		// A scanned folder may not be moved below the unread one either.
		"into": b.Rename(ctx, "/free", "/odd/sub/free"),
	} {
		if err != errBelowUnread {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := os.Stat(filepath.Join(f.root, "odd", "sub", "inner", InstanceMarker)); err != nil {
		t.Fatalf("the alias moved: %v", err)
	}
	// Folders beside the unread one still work.
	must(t, b.Rename(ctx, "/free", "/free2"))
}

// A folder that becomes readable after the scan keeps its folders locked
// until the source is searched again.
func TestFolderBelowUnreadOpenedLaterIsLocked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	f := newFixture(t, false)
	aliasBelow(t, f, "U")
	u := filepath.Join(f.root, "U")
	must(t, os.Chmod(u, 0o200))
	b := f.open(t)
	must(t, os.Chmod(u, 0o755))
	if err := b.Rename(context.Background(), "/U/sub", "/moved"); err != errBelowUnread {
		t.Fatalf("rename below the unread folder: %v", err)
	}
	if err := b.Remove(context.Background(), "/U/sub", true, files.Budget{}); err == nil {
		t.Fatal("removed below the unread folder")
	}
}

// A root whose own marker cannot be read by the scan (the open read it
// just before) leaves the whole source not searched, never partly checked
// with nothing locked.
func TestUnreadRootIsNotPartlyChecked(t *testing.T) {
	f := newFixture(t, false)
	must(t, os.Mkdir(filepath.Join(f.root, "d"), 0o755))
	calls := 0
	lowered(t, &readMarker, func(d int, st *unix.Stat_t) ([]byte, error) {
		if calls++; calls == 2 {
			return nil, unix.EIO
		}
		return readToken(d, st)
	})
	writeFile(t, filepath.Join(f.root, InstanceMarker), strings.Repeat("0", tokenLen))
	b := f.open(t)
	if f.src.scan.result != scanIncomplete {
		t.Fatalf("scan %d", f.src.scan.result)
	}
	if err := b.Rename(context.Background(), "/d", "/e"); err != errUnverified {
		t.Fatalf("rename: %v", err)
	}
}
