package local

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// refusesProtected runs every operation of the backend against the
// protected directory at p (and the file name inside it) and fails when
// one of them reaches it. Through a link (link true), the operations on
// p itself apply to the link, which belongs to the source; only the
// paths through it are checked.
func refusesProtected(t *testing.T, b *Backend, p, name string, link bool) {
	t.Helper()
	ctx := context.Background()
	denied := func(what string, err error) {
		t.Helper()
		if fault.CodeOf(err) != fault.FilePermissionDenied {
			t.Errorf("%s: %v, want a refusal", what, err)
		}
	}
	_, err := readAll(t, b, p+"/"+name)
	denied("read", err)
	_, err = b.OpenListing(ctx, p)
	denied("list", err)
	_, err = b.Stat(ctx, p+"/"+name, true)
	denied("stat", err)
	denied("walk", b.Walk(ctx, "/", files.Budget{}, func(files.Entry) error { return nil }))
	if b.src.Def.ReadOnly {
		return
	}
	_, err = write(b, p+"/planted", "x", files.WriteOptions{})
	denied("write", err)
	denied("mkdir", b.Mkdir(ctx, p+"/planted-dir"))
	denied("remove file", b.Remove(ctx, p+"/"+name, false, files.Budget{}))
	if link {
		return
	}
	denied("remove tree", b.Remove(ctx, p, true, files.Budget{}))
	denied("chmod", b.Chmod(ctx, p, 0o777))
	denied("rename", b.Rename(ctx, p, "/moved-away"))
}

// TestDataDirBelowTheSource is the shape of a container with the whole
// array as a source and DATA_DIR bound from a folder of that array. The
// source is refused as a whole: inside it a folder above DATA_DIR could
// be renamed. When DATA_DIR is mounted below a source that is already
// open (the scan found it clean), nothing of DATA_DIR can be read,
// listed, changed or deleted through it, by path, through a link inside
// the source, or with a part of DATA_DIR bound elsewhere below the
// source. Needs a mount namespace (unshare -rm, or root).
func TestDataDirBelowTheSource(t *testing.T) {
	for _, readOnly := range []bool{true, false} {
		f := newFixture(t, readOnly)
		must(t, os.MkdirAll(filepath.Join(f.data, "keys"), 0o700))
		writeFile(t, filepath.Join(f.data, "keys", "k"), "K")
		appdata := filepath.Join(f.root, "appdata", "webssh", "data")
		part := filepath.Join(f.root, "keys-alias")
		must(t, os.MkdirAll(appdata, 0o755))
		must(t, os.Mkdir(part, 0o755))
		b := f.open(t)
		requireMount(t, bindMount(f.data, appdata))
		t.Cleanup(func() { unmount(appdata) })
		must(t, bindMount(filepath.Join(f.data, "keys"), part))
		t.Cleanup(func() { unmount(part) })
		must(t, os.Symlink("appdata/webssh/data", filepath.Join(f.root, "link")))

		fresh := NewSource(f.src.Def, f.protected())
		if _, err := fresh.Open(context.Background()); err == nil || fresh.Status().State != StateBlocked {
			t.Fatalf("a source containing DATA_DIR opened: %v, state %s", err, fresh.Status().State)
		}

		refusesProtected(t, b, "/appdata/webssh/data", "secret_key", false)
		refusesProtected(t, b, "/link", "secret_key", true)
		refusesProtected(t, b, "/keys-alias", "k", false)
		if got := readFile(t, filepath.Join(f.data, "secret_key")); got != "KEY" {
			t.Fatalf("DATA_DIR changed: %q", got)
		}
		if names := listNames(t, b, "/"); len(names) == 0 {
			t.Fatal("the rest of the source is unusable")
		}
		if !readOnly {
			if _, err := write(b, "/appdata/other", "fine", files.WriteOptions{}); err != nil {
				t.Fatalf("write beside DATA_DIR: %v", err)
			}
		}
	}
}

// TestProtectedBelowTheRoot checks the same rules without a mount: the
// scan is told that a folder of the source is protected, as an alias of
// DATA_DIR there would be. Runs everywhere.
func TestProtectedBelowTheRoot(t *testing.T) {
	f := newFixture(t, false)
	inner := filepath.Join(f.root, "inner")
	must(t, os.MkdirAll(filepath.Join(inner, "deeper"), 0o755))
	writeFile(t, filepath.Join(inner, "secret_key"), "KEY")
	writeFile(t, filepath.Join(inner, "deeper", "x"), "X")
	above := filepath.Join(f.root, "parent")
	must(t, os.MkdirAll(filepath.Join(above, "child"), 0o755))
	b := f.open(t)
	b.set = withIdents(t, b.set, []string{inner}, []string{above})

	refusesProtected(t, b, "/inner", "secret_key", false)
	refusesProtected(t, b, "/inner/deeper", "x", false)
	ctx := context.Background()
	for what, err := range map[string]error{
		"rename above": b.Rename(ctx, "/parent", "/elsewhere"),
		"remove above": b.Remove(ctx, "/parent", true, files.Budget{}),
		"chmod above":  b.Chmod(ctx, "/parent", 0o700),
	} {
		if fault.CodeOf(err) != fault.FilePermissionDenied {
			t.Errorf("%s: %v", what, err)
		}
	}
	// Inside a directory above DATA_DIR the source works as usual.
	if _, err := write(b, "/parent/child/ok", "ok", files.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(inner, "secret_key")); got != "KEY" {
		t.Fatalf("protected file changed: %q", got)
	}
	if _, err := os.Stat(filepath.Join(above, "child")); err != nil {
		t.Fatal(err)
	}
}

// withIdents copies set and adds the directories as protected (inside)
// and as containing a protected one (above).
func withIdents(t *testing.T, set *protectedSet, inside, above []string) *protectedSet {
	t.Helper()
	out := &protectedSet{inside: map[ident]bool{}, above: map[ident]bool{}, trees: set.trees, token: set.token}
	for id := range set.inside {
		out.inside[id] = true
	}
	for id := range set.above {
		out.above[id] = true
	}
	add := func(m map[ident]bool, dirs []string) {
		for _, d := range dirs {
			id, ok := statIdent(d)
			if !ok {
				t.Fatalf("stat %s", d)
			}
			m[id] = true
		}
	}
	add(out.inside, inside)
	add(out.above, above)
	return out
}

// The scan of the protected directories is shared by the sources of a
// service and repeated only after guardRefresh, so the administration
// page and every open do not walk DATA_DIR again.
func TestProtectedScanIsShared(t *testing.T) {
	f := newFixture(t, true)
	g := newGuard(f.protected())
	first, err := g.current()
	must(t, err)
	must(t, os.Mkdir(filepath.Join(f.data, "later"), 0o700))
	again, err := g.current()
	must(t, err)
	if first != again {
		t.Fatal("scanned again within the refresh time")
	}
	g.at = g.at.Add(-guardRefresh)
	fresh, err := g.current()
	must(t, err)
	id, _ := statIdent(filepath.Join(f.data, "later"))
	if fresh == first || !fresh.inside[id] {
		t.Fatal("not scanned again after the refresh time")
	}
	svc := NewService([]Definition{{ID: "a", Path: f.root}, {ID: "b", Path: f.root}}, f.protected())
	if svc.byID["a"].guard != svc.byID["b"].guard {
		t.Fatal("sources of one service scan separately")
	}
}

// Only folders count towards maxProtectedDirs: a DATA_DIR with many
// files is not refused for its size.
func TestProtectedScanCountsFolders(t *testing.T) {
	dir := t.TempDir()
	for i := range 50 {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("f%d", i)), "")
	}
	got, err := treeIdents(dir)
	if err != nil || len(got) != 1 {
		t.Fatalf("%d folders, %v", len(got), err)
	}
	var st unix.Stat_t
	must(t, unix.Stat(dir, &st))
	if !got[identOf(&st)] {
		t.Fatal("the tree itself is missing")
	}
	if _, err := treeIdents(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing tree: %v", err)
	}
}
