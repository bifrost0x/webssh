package local

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// plantAlias builds a folder of the source that holds what DATA_DIR
// holds, marker included, as DATA_DIR looks through another file system
// (an Unraid user share over the cache disk): same content, other
// device and inode numbers. Without root, a copy is the closest stand-in.
// Tests of the checks on each access plant it after the first open, when
// the discovery scan has found the source clean, as with a folder that
// appears while WebSSH runs; TestDiscovery* cover the scan.
func plantAlias(t *testing.T, f *fixture, rel string) string {
	t.Helper()
	dir := filepath.Join(f.root, rel)
	must(t, os.MkdirAll(filepath.Join(dir, "deeper"), 0o755))
	writeFile(t, filepath.Join(dir, "secret_key"), "KEY")
	writeFile(t, filepath.Join(dir, "deeper", "x"), "X")
	writeFile(t, filepath.Join(dir, InstanceMarker), readFile(t, filepath.Join(f.data, InstanceMarker)))
	return dir
}

func TestInstanceMarkerAliasIsRefused(t *testing.T) {
	for _, readOnly := range []bool{true, false} {
		f := newFixture(t, readOnly)
		b := f.open(t)
		plantAlias(t, f, "appdata/webssh")
		must(t, os.Symlink("appdata/webssh", filepath.Join(f.root, "link")))
		refusesProtected(t, b, "/appdata/webssh", "secret_key", false)
		refusesProtected(t, b, "/appdata/webssh/deeper", "x", false)
		refusesProtected(t, b, "/link", "secret_key", true)
		if names := listNames(t, b, "/appdata"); len(names) != 1 {
			t.Fatalf("the parent folder is unusable: %v", names)
		}
		if readOnly {
			continue
		}
		ctx := context.Background()
		writeFile(t, filepath.Join(f.root, "plain"), "p")
		writeFile(t, filepath.Join(f.root, "appdata", "sibling"), "s")
		for what, err := range map[string]error{
			"move into":    b.Rename(ctx, "/plain", "/appdata/webssh/plain"),
			"remove outer": b.Remove(ctx, "/appdata", true, files.Budget{}),
			"chmod file":   b.Chmod(ctx, "/appdata/webssh/secret_key", 0o666),
		} {
			if fault.CodeOf(err) != fault.FilePermissionDenied {
				t.Errorf("%s: %v, want a refusal", what, err)
			}
		}
		// The recursive remove is refused before anything is deleted.
		if _, err := os.Stat(filepath.Join(f.root, "appdata", "webssh", "secret_key")); err != nil {
			t.Fatal(err)
		}
		for _, kept := range []string{"plain", "appdata/sibling"} {
			if _, err := os.Stat(filepath.Join(f.root, kept)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A file named like the marker without the token blocks nothing: a user
// cannot lock folders of others, or anything at all, without the token.
func TestInstanceMarkerWithoutTokenIsIgnored(t *testing.T) {
	f := newFixture(t, false)
	cases := map[string]func(dir string){
		"other token": func(dir string) {
			writeFile(t, filepath.Join(dir, InstanceMarker), strings.Repeat("0", tokenLen))
		},
		"token and newline": func(dir string) {
			writeFile(t, filepath.Join(dir, InstanceMarker), string(f.token)+"\n")
		},
		"empty": func(dir string) { writeFile(t, filepath.Join(dir, InstanceMarker), "") },
		"link to the real marker": func(dir string) {
			must(t, os.Symlink(filepath.Join(f.data, InstanceMarker), filepath.Join(dir, InstanceMarker)))
		},
		"fifo": func(dir string) { must(t, unix.Mkfifo(filepath.Join(dir, InstanceMarker), 0o644)) },
		"folder": func(dir string) {
			must(t, os.Mkdir(filepath.Join(dir, InstanceMarker), 0o755))
		},
	}
	b := f.open(t)
	ctx := context.Background()
	for name, plant := range cases {
		dir := filepath.Join(f.root, strings.ReplaceAll(name, " ", "-"))
		must(t, os.Mkdir(dir, 0o755))
		writeFile(t, filepath.Join(dir, "file"), "ok")
		plant(dir)
		p := "/" + filepath.Base(dir)
		if got, err := readAll(t, b, p+"/file"); err != nil || got != "ok" {
			t.Errorf("%s: read %q, %v", name, got, err)
		}
		listNames(t, b, p)
		if _, err := write(b, p+"/new", "n", files.WriteOptions{}); err != nil {
			t.Errorf("%s: write: %v", name, err)
		}
		if err := b.Chmod(ctx, p, 0o750); err != nil {
			t.Errorf("%s: chmod: %v", name, err)
		}
		if err := b.Rename(ctx, p, p+"-moved"); err != nil {
			t.Errorf("%s: rename: %v", name, err)
		}
		if err := b.Remove(ctx, p+"-moved", true, files.Budget{}); err != nil {
			t.Errorf("%s: remove: %v", name, err)
		}
	}
}

// A source whose root is, or lies in, a folder with the marker does not
// open.
func TestInstanceMarkerBlocksTheRoot(t *testing.T) {
	f := newFixture(t, false)
	alias := plantAlias(t, f, "alias")
	for _, path := range []string{alias, filepath.Join(alias, "deeper")} {
		src := NewSource(Definition{ID: "x", Path: path, MaxOperations: 2, OperationTimeout: 5 * time.Second}, f.protected())
		if _, err := src.Open(context.Background()); err == nil || src.Status().State != StateBlocked {
			t.Errorf("%s opened: %v, state %s", path, err, src.Status().State)
		}
	}
	// Without the token the check is off.
	p := f.protected()
	p.Token = nil
	src := NewSource(Definition{ID: "x", Path: alias, MaxOperations: 2, OperationTimeout: 5 * time.Second}, p)
	b, err := src.Open(context.Background())
	must(t, err)
	_ = b.Close()
}

// The marker appearing in the root of an open source (DATA_DIR mounted
// over it later) stops every further access.
func TestInstanceMarkerInTheOpenRoot(t *testing.T) {
	f := newFixture(t, true)
	b := f.open(t)
	writeFile(t, filepath.Join(f.root, InstanceMarker), string(f.token))
	if _, err := b.OpenListing(context.Background(), "/"); fault.CodeOf(err) != fault.FilePermissionDenied {
		t.Fatalf("list: %v", err)
	}
}

// A marker of the token's size that the process cannot read counts only
// when another account owns it: the marker WebSSH wrote, seen through an
// alias that maps the owner away and hides the content (root_squash, an
// idmapped mount). One the process owns and cannot read is not WebSSH's,
// so a user cannot block a source with a file set to 0000.
func TestInstanceMarkerUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	f := newFixture(t, false)
	dir := plantAlias(t, f, "squashed")
	must(t, os.Chmod(filepath.Join(dir, InstanceMarker), 0))
	writeFile(t, filepath.Join(dir, "file"), "ok")
	b := f.open(t)
	if f.src.Status().State != StateReady {
		t.Fatalf("state %s", f.src.Status().State)
	}
	if got, err := readAll(t, b, "/squashed/file"); err != nil || got != "ok" {
		t.Fatalf("own unreadable marker: read %q, %v", got, err)
	}
	// The same file under another owner, as an alias shows it.
	lowered(t, &processUID, processUID+1)
	refusesProtected(t, b, "/squashed", "secret_key", false)
	fresh := NewSource(f.src.Def, f.protected())
	if _, err := fresh.Open(context.Background()); err == nil || fresh.Status().State != StateBlocked {
		t.Fatalf("foreign unreadable marker: %v", err)
	}
	if !unreadableMarker(&unix.Stat_t{Uid: 7}, 8) || unreadableMarker(&unix.Stat_t{Uid: 8}, 8) {
		t.Fatal("owner rule")
	}
}

// The marker name cannot be created, moved onto or changed through a
// source, in any case of letters; a file of that name that is not a
// marker can be removed.
func TestInstanceMarkerNameIsReserved(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	ctx := context.Background()
	writeFile(t, filepath.Join(f.root, "plain"), "p")
	writeFile(t, filepath.Join(f.root, InstanceMarker), "planted on the host")
	upper := strings.ToUpper(InstanceMarker)
	_, werr := write(b, "/"+InstanceMarker, "x", files.WriteOptions{})
	_, uerr := write(b, "/sub-"+upper, "x", files.WriteOptions{})
	_, cerr := write(b, "/"+upper, "x", files.WriteOptions{})
	for what, err := range map[string]error{
		"write":       werr,
		"write upper": cerr,
		"mkdir":       b.Mkdir(ctx, "/"+InstanceMarker),
		"rename onto": b.Rename(ctx, "/plain", "/"+InstanceMarker),
		"chmod":       b.Chmod(ctx, "/"+InstanceMarker, 0),
	} {
		if !errors.Is(err, errReservedName) {
			t.Errorf("%s: %v, want the reserved name refused", what, err)
		}
	}
	if uerr != nil {
		t.Fatalf("a name that only contains it: %v", uerr)
	}
	must(t, b.Remove(ctx, "/"+InstanceMarker, false, files.Budget{}))
}

// An SMB or CIFS share drops trailing dots and spaces as Windows does, so
// those names are the marker there too.
func TestReservedNameTrailingDotsAndSpaces(t *testing.T) {
	for _, name := range []string{InstanceMarker, InstanceMarker + ".", InstanceMarker + " ", InstanceMarker + ". .",
		strings.ToUpper(InstanceMarker) + ".."} {
		if !errors.Is(reservedName(name), errReservedName) {
			t.Errorf("%q not reserved", name)
		}
	}
	for _, name := range []string{InstanceMarker + "-x", "." + InstanceMarker, InstanceMarker + ".x", "webssh-instance."} {
		if err := reservedName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// A folder the process may not search cannot hold a reachable marker;
// it is not refused for that, the file system answers as before.
func TestInstanceMarkerUnsearchableFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	f := newFixture(t, false)
	dir := filepath.Join(f.root, "noexec")
	must(t, os.Mkdir(dir, 0o755))
	must(t, os.Chmod(dir, 0o644))
	defer os.Chmod(dir, 0o755)
	n, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(n)
	set := &protectedSet{token: f.token}
	if marked, err := set.marked(n); marked || err != nil {
		t.Fatalf("marked = %v, %v", marked, err)
	}
}

func TestWriteInstanceMarker(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, InstanceMarker)
	first := NewInstanceToken()
	must(t, WriteInstanceMarker(dir, first))
	info, err := os.Lstat(marker)
	must(t, err)
	if info.Mode() != 0o600 || info.Size() != tokenLen || readFile(t, marker) != string(first) {
		t.Fatalf("marker %v, size %d", info.Mode(), info.Size())
	}
	// Every start writes a new token over the old marker, whatever it
	// held: a token known from before the start is worthless after it.
	// Replacing an existing file shows the rename; a hard link cannot.
	for _, old := range []string{string(first), "", "short", strings.Repeat("g", tokenLen)} {
		writeFile(t, marker, old)
		next := NewInstanceToken()
		must(t, WriteInstanceMarker(dir, next))
		if bytes.Equal(next, first) || readFile(t, marker) != string(next) {
			t.Fatalf("old content %q kept", old)
		}
		if info, _ := os.Lstat(marker); info.Mode() != 0o600 {
			t.Fatalf("mode %v", info.Mode())
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, instanceTemp)); !os.IsNotExist(err) {
		t.Fatalf("temporary file left: %v", err)
	}
	// A leftover temporary file from an interrupted start is replaced.
	writeFile(t, filepath.Join(dir, instanceTemp), "partial")
	must(t, WriteInstanceMarker(dir, first))
	if readFile(t, marker) != string(first) {
		t.Fatal("not written over a leftover temporary file")
	}
}

// Anything but a regular file under the name is left alone and stops
// the start with the path in the message.
func TestWriteInstanceMarkerRefusesOtherObjects(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "target")
	writeFile(t, outside, "keep")
	plant := map[string]func(string) error{
		"link":   func(p string) error { return os.Symlink(outside, p) },
		"folder": func(p string) error { return os.Mkdir(p, 0o700) },
		"fifo":   func(p string) error { return unix.Mkfifo(p, 0o600) },
	}
	for name, fn := range plant {
		dir := t.TempDir()
		marker := filepath.Join(dir, InstanceMarker)
		must(t, fn(marker))
		err := WriteInstanceMarker(dir, NewInstanceToken())
		if err == nil || !strings.Contains(err.Error(), marker) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if readFile(t, outside) != "keep" {
		t.Fatal("the link target was changed")
	}
	if err := WriteInstanceMarker(filepath.Join(t.TempDir(), "missing"), NewInstanceToken()); err == nil {
		t.Fatal("a missing directory was accepted")
	}
}

// TestOverlayAliasOfDataDir is the real case: DATA_DIR seen through an
// overlay below the source, with device and inode numbers of the
// overlay. Only the marker finds it. Needs a mount namespace (unshare
// -rm, or root).
func TestOverlayAliasOfDataDir(t *testing.T) {
	f := newFixture(t, false)
	must(t, os.MkdirAll(filepath.Join(f.data, "keys"), 0o700))
	writeFile(t, filepath.Join(f.data, "keys", "k"), "K")
	upper, work := filepath.Join(f.base, "upper"), filepath.Join(f.base, "work")
	mnt := filepath.Join(f.root, "appdata")
	for _, d := range []string{upper, work, mnt} {
		must(t, os.Mkdir(d, 0o755))
	}
	b := f.open(t) // before the mount: the scan finds the source clean
	requireMount(t, unix.Mount("overlay", mnt, "overlay", 0, "lowerdir="+f.data+",upperdir="+upper+",workdir="+work))
	t.Cleanup(func() { unmount(mnt) })
	if id, _ := statIdent(mnt); id == mustIdent(t, f.data) {
		t.Fatal("the overlay shares the ident of DATA_DIR")
	}
	refusesProtected(t, b, "/appdata", "secret_key", false)
	refusesProtected(t, b, "/appdata/keys", "k", false)
	for _, path := range []string{mnt, f.root} {
		src := NewSource(Definition{ID: "x", Path: path, MaxOperations: 2, OperationTimeout: 5 * time.Second}, f.protected())
		if _, err := src.Open(context.Background()); err == nil || src.Status().State != StateBlocked {
			t.Fatalf("%s opened: %v", path, err)
		}
	}
}

func mustIdent(t *testing.T, p string) ident {
	t.Helper()
	id, ok := statIdent(p)
	if !ok {
		t.Fatalf("stat %s", p)
	}
	return id
}

// Following links checks every folder a name is looked up in: a
// protected folder answers neither whether a name exists in it nor
// where a link in it points.
func TestResolveConfinesEveryFolder(t *testing.T) {
	f := newFixture(t, true)
	b := f.open(t)
	dir := plantAlias(t, f, "alias")
	writeFile(t, filepath.Join(f.root, "plain"), "p")
	must(t, os.Symlink("../plain", filepath.Join(dir, "out")))
	must(t, os.Symlink("alias/deeper", filepath.Join(f.root, "via")))
	ctx := context.Background()
	for _, p := range []string{"/alias/missing", "/alias/out", "/alias/deeper/x", "/via/x", "/via/missing", "/alias/out/../plain"} {
		if _, err := b.Stat(ctx, p, true); fault.CodeOf(err) != fault.FilePermissionDenied {
			t.Errorf("stat %s: %v, want a refusal", p, err)
		}
	}
	// Outside the protected folder links resolve as before.
	must(t, os.Symlink("plain", filepath.Join(f.root, "link")))
	if e, err := b.Stat(ctx, "/link", true); err != nil || e.Path != "/plain" {
		t.Fatalf("stat /link: %+v, %v", e, err)
	}
	if _, err := b.Stat(ctx, "/missing", true); fault.CodeOf(err) != fault.FileNotFound {
		t.Fatalf("stat /missing: %v", err)
	}
}
