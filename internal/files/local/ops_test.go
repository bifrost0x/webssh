package local

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/platform"
)

func TestWriteNewReplaceAndConflicts(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	res, err := write(b, "/a.txt", "hello", files.WriteOptions{})
	must(t, err)
	if res.Revision != files.Revision([]byte("hello")) || res.Size != 5 {
		t.Fatalf("result = %+v", res)
	}
	if got := readFile(t, filepath.Join(f.root, "a.txt")); got != "hello" {
		t.Fatalf("content = %q", got)
	}
	// Exclusive refuses an existing name and keeps the file.
	_, err = write(b, "/a.txt", "other", files.WriteOptions{Exclusive: true})
	wantCode(t, err, fault.FileConflict)
	// A replacement keeps the permission bits.
	must(t, os.Chmod(filepath.Join(f.root, "a.txt"), 0o640))
	_, err = write(b, "/a.txt", "replaced", files.WriteOptions{})
	must(t, err)
	info, _ := os.Stat(filepath.Join(f.root, "a.txt"))
	if info.Mode().Perm() != 0o640 || readFile(t, filepath.Join(f.root, "a.txt")) != "replaced" {
		t.Fatalf("replacement: mode %v", info.Mode())
	}
	// A directory is never replaced by a file.
	must(t, os.Mkdir(filepath.Join(f.root, "dir"), 0o755))
	_, err = write(b, "/dir", "x", files.WriteOptions{})
	wantCode(t, err, fault.AtomicReplaceUnavailable)
	if left := stagingLeft(t, f.root); len(left) != 0 {
		t.Fatalf("staging files left: %v", left)
	}
}

func TestWriteBoundsLeaveTargetUnchanged(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	writeFile(t, filepath.Join(f.root, "keep"), "original")
	// More bytes than declared.
	_, err := b.Write(context.Background(), "/keep", strings.NewReader("too long"), files.WriteOptions{Size: 3})
	wantCode(t, err, fault.SourceChanged)
	// Fewer bytes than declared.
	_, err = b.Write(context.Background(), "/keep", strings.NewReader("ab"), files.WriteOptions{Size: 10})
	wantCode(t, err, fault.SourceChanged)
	// Above MaxBytes.
	_, err = b.Write(context.Background(), "/keep", strings.NewReader("abcdef"), files.WriteOptions{Size: -1, MaxBytes: 4})
	wantCode(t, err, fault.LimitExceeded)
	if got := readFile(t, filepath.Join(f.root, "keep")); got != "original" {
		t.Fatalf("target changed: %q", got)
	}
	if left := stagingLeft(t, f.root); len(left) != 0 {
		t.Fatalf("staging files left: %v", left)
	}
}

func TestEditorRevision(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	writeFile(t, filepath.Join(f.root, "doc"), "v1")
	_, err := write(b, "/doc", "v2", files.WriteOptions{ExpectedRevision: files.Revision([]byte("stale"))})
	wantCode(t, err, fault.EditConflict)
	_, err = write(b, "/doc", "v2", files.WriteOptions{ExpectedRevision: files.Revision([]byte("v1"))})
	must(t, err)
	_, err = write(b, "/gone", "v2", files.WriteOptions{ExpectedRevision: files.Revision([]byte("v1"))})
	wantCode(t, err, fault.EditConflict)
}

func TestNewFileModes(t *testing.T) {
	old := unix.Umask(0o022)
	defer unix.Umask(old)
	f := newFixture(t, false)
	b := f.open(t)
	_, err := write(b, "/umask", "x", files.WriteOptions{})
	must(t, err)
	_, err = write(b, "/private", "x", files.WriteOptions{Private: true})
	must(t, err)
	must(t, b.Mkdir(context.Background(), "/d"))
	f.src.Def.FileMode, f.src.Def.DirMode = 0o660, 0o2770&0o777
	_, err = write(b, "/exact", "x", files.WriteOptions{})
	must(t, err)
	must(t, b.Mkdir(context.Background(), "/d2"))
	for name, want := range map[string]fs.FileMode{"umask": 0o644, "private": 0o600, "d": 0o755, "exact": 0o660, "d2": 0o770} {
		info, err := os.Stat(filepath.Join(f.root, name))
		must(t, err)
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", name, info.Mode().Perm(), want)
		}
	}
}

func TestRenameNeverReplaces(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	ctx := context.Background()
	writeFile(t, filepath.Join(f.root, "a"), "A")
	writeFile(t, filepath.Join(f.root, "b"), "B")
	must(t, os.Mkdir(filepath.Join(f.root, "d1"), 0o755))
	must(t, os.Mkdir(filepath.Join(f.root, "d2"), 0o755))
	wantCode(t, b.Rename(ctx, "/a", "/b"), fault.FileConflict)
	wantCode(t, b.Rename(ctx, "/d1", "/d2"), fault.FileConflict)
	if readFile(t, filepath.Join(f.root, "b")) != "B" || readFile(t, filepath.Join(f.root, "a")) != "A" {
		t.Fatal("rename replaced a file")
	}
	must(t, b.Rename(ctx, "/a", "/d1/a"))
	must(t, b.Rename(ctx, "/d1", "/d3"))
	if readFile(t, filepath.Join(f.root, "d3", "a")) != "A" {
		t.Fatal("rename lost the file")
	}
}

// TestRenamePlaceholder runs the fallback for file systems without
// RENAME_NOREPLACE (NFS, sshfs) directly.
func TestRenamePlaceholder(t *testing.T) {
	dir := t.TempDir()
	d, err := os.Open(dir)
	must(t, err)
	defer d.Close()
	writeFile(t, filepath.Join(dir, "a"), "A")
	writeFile(t, filepath.Join(dir, "b"), "B")
	must(t, os.Mkdir(filepath.Join(dir, "x"), 0o755))
	writeFile(t, filepath.Join(dir, "x", "in"), "IN")
	must(t, os.Mkdir(filepath.Join(dir, "y"), 0o755))
	if err := renamePlaceholder(d, "a", d, "b"); err != unix.EEXIST {
		t.Fatalf("file onto file: %v", err)
	}
	if err := renamePlaceholder(d, "x", d, "y"); err != unix.EEXIST {
		t.Fatalf("dir onto empty dir: %v", err)
	}
	if readFile(t, filepath.Join(dir, "b")) != "B" {
		t.Fatal("placeholder replaced a file")
	}
	must(t, renamePlaceholder(d, "a", d, "c"))
	must(t, renamePlaceholder(d, "x", d, "z"))
	if readFile(t, filepath.Join(dir, "c")) != "A" || readFile(t, filepath.Join(dir, "z", "in")) != "IN" {
		t.Fatal("fallback rename lost data")
	}
	names, _ := os.ReadDir(dir)
	if len(names) != 4 {
		t.Fatalf("entries after renames: %v", names)
	}
	// A folder into itself fails and leaves no placeholder.
	if err := renamePlaceholder(d, "z", d, "z/sub"); err == nil {
		t.Fatal("moved a folder into itself")
	}
	if _, err := os.Stat(filepath.Join(dir, "z", "sub")); !os.IsNotExist(err) {
		t.Fatal("placeholder left behind")
	}
}

// Without RENAME_NOREPLACE a file is moved with a hard link, which fails
// on an existing name in one step: no moment exists in which a file
// another process put there could be replaced.
func TestRenameFallbackLinksFiles(t *testing.T) {
	dir := t.TempDir()
	d, err := os.Open(dir)
	must(t, err)
	defer d.Close()
	writeFile(t, filepath.Join(dir, "a"), "A")
	writeFile(t, filepath.Join(dir, "taken"), "OTHER")
	must(t, os.Symlink("a", filepath.Join(dir, "l")))
	if err := renameFallback(d, "a", d, "taken"); err != unix.EEXIST {
		t.Fatalf("onto an existing file: %v", err)
	}
	if readFile(t, filepath.Join(dir, "taken")) != "OTHER" || readFile(t, filepath.Join(dir, "a")) != "A" {
		t.Fatal("a refused move changed a file")
	}
	must(t, renameFallback(d, "a", d, "b"))
	must(t, renameFallback(d, "l", d, "l2"))
	if readFile(t, filepath.Join(dir, "b")) != "A" {
		t.Fatal("moved file lost its content")
	}
	if target, err := os.Readlink(filepath.Join(dir, "l2")); err != nil || target != "a" {
		t.Fatalf("moved link: %q %v", target, err)
	}
	for _, gone := range []string{"a", "l"} {
		if _, err := os.Lstat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Fatalf("old name %s still there", gone)
		}
	}
	var st unix.Stat_t
	must(t, unix.Stat(filepath.Join(dir, "b"), &st))
	if st.Nlink != 1 {
		t.Fatalf("link count %d", st.Nlink)
	}
}

// The owner may change the bits of a file it cannot read, so a file set
// to 0000 can be given its bits back through the source. A folder the
// process cannot search is not changed: what is inside it is unknown, and
// it could be DATA_DIR seen through an alias that hides it.
func TestChmodWithoutReadPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	// The server hides its memory, which hands its /proc entries to root;
	// the path through /proc/self/fd has to work in that state as well.
	must(t, platform.HideMemory())
	f := newFixture(t, false)
	b := f.open(t)
	ctx := context.Background()
	writeFile(t, filepath.Join(f.root, "f"), "x")
	must(t, os.Mkdir(filepath.Join(f.root, "d"), 0o755))
	must(t, b.Chmod(ctx, "/f", 0))
	must(t, b.Chmod(ctx, "/f", 0o640))
	must(t, b.Chmod(ctx, "/d", 0))
	if err := b.Chmod(ctx, "/d", 0o750); err != errUncheckable {
		t.Fatalf("chmod of an unsearchable folder: %v", err)
	}
	if err := b.Rename(ctx, "/d", "/d2"); err != errUncheckable {
		t.Fatalf("rename of an unsearchable folder: %v", err)
	}
	must(t, os.Chmod(filepath.Join(f.root, "d"), 0o750))
	for name, want := range map[string]fs.FileMode{"f": 0o640, "d": 0o750} {
		info, err := os.Stat(filepath.Join(f.root, name))
		must(t, err)
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode %v", name, info.Mode())
		}
	}
	if readFile(t, filepath.Join(f.root, "f")) != "x" {
		t.Fatal("content changed")
	}
}

func TestRemoveRecursiveBudgetAndLinks(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	ctx := context.Background()
	tree := filepath.Join(f.root, "tree")
	must(t, os.MkdirAll(filepath.Join(tree, "a", "b"), 0o755))
	writeFile(t, filepath.Join(tree, "a", "b", "f"), "x")
	writeFile(t, filepath.Join(tree, "g"), "y")
	must(t, os.Symlink(f.outside, filepath.Join(tree, "a", "out")))
	// Beyond the budget nothing is deleted.
	wantCode(t, b.Remove(ctx, "/tree", true, files.Budget{MaxMembers: 3}), fault.LimitExceeded)
	if _, err := os.Stat(filepath.Join(tree, "a", "b", "f")); err != nil {
		t.Fatal("budget refusal deleted something")
	}
	wantCode(t, b.Remove(ctx, "/tree", false, files.Budget{}), fault.FileConflict)
	must(t, b.Remove(ctx, "/tree", true, files.Budget{}))
	if _, err := os.Stat(tree); !os.IsNotExist(err) {
		t.Fatal("tree not removed")
	}
	if readFile(t, filepath.Join(f.outside, "secret")) != "TOPSECRET" {
		t.Fatal("outside changed")
	}
	if err := b.Remove(ctx, "/", true, files.Budget{}); err == nil {
		t.Fatal("removed the root")
	}
}

func TestChmod(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	ctx := context.Background()
	writeFile(t, filepath.Join(f.root, "f"), "x")
	must(t, os.Mkdir(filepath.Join(f.root, "d"), 0o755))
	must(t, b.Chmod(ctx, "/f", 0o600))
	must(t, b.Chmod(ctx, "/d", 0o700))
	for name, want := range map[string]fs.FileMode{"f": 0o600, "d": 0o700} {
		info, _ := os.Stat(filepath.Join(f.root, name))
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode %v", name, info.Mode())
		}
	}
	// Set-user-ID, set-group-ID and sticky are never set.
	for _, m := range []fs.FileMode{fs.ModeSetuid | 0o755, fs.ModeSetgid | 0o755, fs.ModeSticky | 0o755} {
		wantCode(t, b.Chmod(ctx, "/f", m), fault.UnsupportedOperation)
	}
	// ChmodExpect refuses an object that changed since it was inspected.
	e, err := b.Stat(ctx, "/f", false)
	must(t, err)
	writeFile(t, filepath.Join(f.root, "f"), "longer content")
	wantCode(t, b.ChmodExpect(ctx, "/f", 0o644, e), fault.MetadataChanged)
}

func TestWalkAndListing(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	must(t, os.MkdirAll(filepath.Join(f.root, "w", "sub"), 0o755))
	writeFile(t, filepath.Join(f.root, "w", "sub", "f"), "12345")
	must(t, os.Symlink(f.outside, filepath.Join(f.root, "w", "link")))
	var seen []string
	must(t, b.Walk(context.Background(), "/w", files.Budget{}, func(e files.Entry) error {
		seen = append(seen, e.Path)
		return nil
	}))
	slices.Sort(seen)
	want := []string{"/w", "/w/link", "/w/sub", "/w/sub/f"}
	if !slices.Equal(seen, want) {
		t.Fatalf("walk = %v, want %v", seen, want)
	}
	wantCode(t, b.Walk(context.Background(), "/w", files.Budget{MaxBytes: 2}, func(files.Entry) error { return nil }), fault.LimitExceeded)
	names := listNames(t, b, "/")
	slices.Sort(names)
	if !slices.Equal(names, []string{"w"}) { // the marker is not listed
		t.Fatalf("listing = %v", names)
	}
}

func TestReadOnlyRefusesEveryMutation(t *testing.T) {
	f := newFixture(t, true)
	writeFile(t, filepath.Join(f.root, "f"), "x")
	must(t, os.Mkdir(filepath.Join(f.root, "d"), 0o755))
	b := f.open(t)
	ctx := context.Background()
	if b.Capabilities().Ops.Has(files.CapWrite) || b.Capabilities().Ops.Has(files.CapDelete) {
		t.Fatalf("read-only capabilities: %v", b.Capabilities().Ops)
	}
	_, err := write(b, "/new", "x", files.WriteOptions{})
	wantCode(t, err, fault.FilePermissionDenied)
	_, err = write(b, "/f", "y", files.WriteOptions{})
	wantCode(t, err, fault.FilePermissionDenied)
	wantCode(t, b.Mkdir(ctx, "/n"), fault.FilePermissionDenied)
	wantCode(t, b.Rename(ctx, "/f", "/g"), fault.FilePermissionDenied)
	wantCode(t, b.Remove(ctx, "/f", false, files.Budget{}), fault.FilePermissionDenied)
	wantCode(t, b.Remove(ctx, "/d", true, files.Budget{}), fault.FilePermissionDenied)
	wantCode(t, b.Chmod(ctx, "/f", 0o600), fault.FilePermissionDenied)
	if readFile(t, filepath.Join(f.root, "f")) != "x" {
		t.Fatal("read-only source changed")
	}
	if got, err := readAll(t, b, "/f"); err != nil || got != "x" {
		t.Fatalf("read = %q, %v", got, err)
	}
}

func TestMarkerIsProtected(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	ctx := context.Background()
	m := "/" + DefaultMarker
	wantCode(t, b.Remove(ctx, m, false, files.Budget{}), fault.FilePermissionDenied)
	wantCode(t, b.Rename(ctx, m, "/x"), fault.FilePermissionDenied)
	writeFile(t, filepath.Join(f.root, "x"), "x")
	wantCode(t, b.Rename(ctx, "/x", m), fault.FilePermissionDenied)
	_, err := write(b, m, "x", files.WriteOptions{})
	wantCode(t, err, fault.FilePermissionDenied)
	// It is not offered in a listing or a folder download either: the
	// page cannot do anything with it.
	for _, n := range listNames(t, b, "/") {
		if n == DefaultMarker {
			t.Fatal("marker listed")
		}
	}
	must(t, b.Walk(ctx, "/", files.Budget{}, func(e files.Entry) error {
		if e.Path == m {
			t.Fatal("marker walked")
		}
		return nil
	}))
	// Reached through a link to the root, the marker is the same file.
	must(t, os.Symlink(".", filepath.Join(f.root, "self")))
	via := "/self/" + DefaultMarker
	for _, n := range listNames(t, b, "/self") {
		if n == DefaultMarker {
			t.Fatal("marker listed through a link to the root")
		}
	}
	wantCode(t, b.Remove(ctx, via, false, files.Budget{}), fault.FilePermissionDenied)
	wantCode(t, b.Rename(ctx, via, "/moved"), fault.FilePermissionDenied)
	wantCode(t, b.Chmod(ctx, via, 0), fault.FilePermissionDenied)
	_, err = write(b, via, "x", files.WriteOptions{})
	wantCode(t, err, fault.FilePermissionDenied)
	if _, err := os.Stat(filepath.Join(f.root, DefaultMarker)); err != nil {
		t.Fatalf("marker gone: %v", err)
	}
	// Another name for the same file, as a case-insensitive share or a
	// hard link gives it, is the marker too.
	must(t, os.Link(filepath.Join(f.root, DefaultMarker), filepath.Join(f.root, ".WEBSSH-SOURCE")))
	wantCode(t, b.Remove(ctx, "/.WEBSSH-SOURCE", false, files.Budget{}), fault.FilePermissionDenied)
	wantCode(t, b.Rename(ctx, "/.WEBSSH-SOURCE", "/moved"), fault.FilePermissionDenied)
	_, err = write(b, "/.WEBSSH-SOURCE", "x", files.WriteOptions{})
	wantCode(t, err, fault.FilePermissionDenied)
	// A file of that name below the root is an ordinary file.
	must(t, b.Mkdir(ctx, "/sub"))
	if _, err := write(b, "/sub/"+DefaultMarker, "x", files.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if names := listNames(t, b, "/sub"); len(names) != 1 {
		t.Fatalf("sub: %v", names)
	}
}

func TestClosedBackendFails(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	l, err := b.OpenListing(context.Background(), "/")
	must(t, err)
	must(t, b.Close())
	if _, _, err := l.Next(context.Background(), 10); err == nil {
		t.Fatal("listing survived Close")
	}
	_, err = b.OpenListing(context.Background(), "/")
	wantCode(t, err, fault.SourceUnavailable)
}

// A refused write names its cause with the reasons every backend shares,
// so the transfer queue explains it like an SFTP or SMB refusal.
func TestRefusedWritesCarryTheSharedReason(t *testing.T) {
	for errno, want := range map[unix.Errno]files.WriteReason{
		unix.EROFS:  files.ReasonReadOnly,
		unix.ENOSPC: files.ReasonNoSpace,
		unix.EDQUOT: files.ReasonNoSpace,
		unix.EACCES: files.ReasonWriteRefused,
		unix.EPERM:  files.ReasonWriteRefused,
	} {
		if got := files.ReasonOf(mapWriteErr(errno)); got != want {
			t.Errorf("%v: reason %q, want %q", errno, got, want)
		}
	}
	// A refused read is no refused write.
	for _, errno := range []unix.Errno{unix.EACCES, unix.EPERM} {
		if got := files.ReasonOf(mapErr(errno)); got != "" {
			t.Errorf("read %v: reason %q", errno, got)
		}
	}
	if os.Geteuid() != 0 {
		rf := newFixture(t, false)
		writeFile(t, filepath.Join(rf.root, "locked"), "x")
		must(t, os.Chmod(filepath.Join(rf.root, "locked"), 0))
		_, err := readAll(t, rf.open(t), "/locked")
		wantCode(t, err, fault.FilePermissionDenied)
		if got := files.ReasonOf(err); got != "" {
			t.Fatalf("unreadable file: reason %q", got)
		}
	}
	f := newFixture(t, true)
	b := f.open(t)
	_, err := write(b, "/new", "x", files.WriteOptions{})
	if got := files.ReasonOf(err); got != files.ReasonReadOnly {
		t.Fatalf("read-only source: reason %q", got)
	}
}

// gatedReader hands out its first chunk, then waits for the gate.
type gatedReader struct {
	first []byte
	gate  chan struct{}
	rest  []byte
	read  chan struct{}
	state int
}

func (g *gatedReader) Read(p []byte) (int, error) {
	switch g.state {
	case 0:
		g.state = 1
		close(g.read)
		return copy(p, g.first), nil
	case 1:
		<-g.gate
		g.state = 2
		return copy(p, g.rest), io.EOF
	}
	return 0, io.EOF
}

// A source closed while a file is being written (the account lost its
// rights) ends the write: nothing more is written and nothing is
// published under the target name.
func TestCloseEndsRunningWrite(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	g := &gatedReader{first: []byte("first"), rest: []byte("second"), gate: make(chan struct{}), read: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := b.Write(context.Background(), "/up", g, files.WriteOptions{Size: int64(len("firstsecond"))})
		done <- err
	}()
	<-g.read
	must(t, b.Close())
	close(g.gate)
	err := <-done
	wantCode(t, err, fault.SourceUnavailable)
	if _, err := os.Stat(filepath.Join(f.root, "up")); !os.IsNotExist(err) {
		t.Fatal("published after the source was closed")
	}
	if left := stagingLeft(t, f.root); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

// A replacement keeps the bits and owner the file had when the write
// began. If they change during the upload, the replacement is refused
// instead of undoing the change.
func TestReplaceRefusesChangedMetadata(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	target := filepath.Join(f.root, "f")
	writeFile(t, target, "old")
	must(t, os.Chmod(target, 0o644))
	g := &gatedReader{first: []byte("new"), rest: []byte("content"), gate: make(chan struct{}), read: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := b.Write(context.Background(), "/f", g, files.WriteOptions{Size: int64(len("newcontent"))})
		done <- err
	}()
	<-g.read
	must(t, os.Chmod(target, 0o600))
	close(g.gate)
	wantCode(t, <-done, fault.FileConflict)
	info, err := os.Stat(target)
	must(t, err)
	if info.Mode().Perm() != 0o600 || readFile(t, target) != "old" {
		t.Fatalf("replaced despite the change: %v %q", info.Mode(), readFile(t, target))
	}
	if left := stagingLeft(t, f.root); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

// A followed Stat names the canonical path of the target, so a copy that
// pinned a folder sees when the folder became a link to another one.
func TestFollowedStatNamesTheTarget(t *testing.T) {
	f := newFixture(t, true)
	b := f.open(t)
	ctx := context.Background()
	must(t, os.MkdirAll(filepath.Join(f.root, "a", "sub"), 0o755))
	must(t, os.Mkdir(filepath.Join(f.root, "other"), 0o755))
	must(t, os.Symlink("a/sub", filepath.Join(f.root, "l1")))
	must(t, os.Symlink("../l1", filepath.Join(f.root, "other", "l2")))
	for p, want := range map[string]string{"/a/sub": "/a/sub", "/l1": "/a/sub", "/other/l2": "/a/sub", "/other/l2/../sub": "/a/sub"} {
		e, err := b.Stat(ctx, p, true)
		if err != nil || e.Path != want || !e.IsDir || e.Name != "sub" {
			t.Errorf("%s: %+v %v", p, e, err)
		}
	}
	// The folder is swapped for a link to another folder of the source.
	must(t, os.Rename(filepath.Join(f.root, "a", "sub"), filepath.Join(f.root, "a", "moved")))
	must(t, os.Symlink("../other", filepath.Join(f.root, "a", "sub")))
	if e, err := b.Stat(ctx, "/a/sub", true); err != nil || e.Path != "/other" {
		t.Fatalf("swapped folder: %+v %v", e, err)
	}
	// Links out of the source, absolute links and loops are not followed.
	must(t, os.Symlink("../../outside", filepath.Join(f.root, "out")))
	must(t, os.Symlink(f.outside, filepath.Join(f.root, "abs")))
	must(t, os.Symlink("loop", filepath.Join(f.root, "loop")))
	for _, p := range []string{"/out", "/abs", "/loop"} {
		if e, err := b.Stat(ctx, p, true); err == nil {
			t.Errorf("%s followed: %+v", p, e)
		}
	}
}

// A profile that refuses hard links (AppArmor without "l") answers
// linkat with EACCES. The move then takes the placeholder way instead of
// failing as a refused write, and still never replaces.
func TestRenameFallbackWithoutLinkPermission(t *testing.T) {
	orig := linkat
	linkat = func(int, string, int, string, int) error { return unix.EACCES }
	defer func() { linkat = orig }()
	dir := t.TempDir()
	d, err := os.Open(dir)
	must(t, err)
	defer d.Close()
	writeFile(t, filepath.Join(dir, "a"), "A")
	writeFile(t, filepath.Join(dir, "taken"), "OTHER")
	if err := renameFallback(d, "a", d, "taken"); err != unix.EEXIST {
		t.Fatalf("onto an existing file: %v", err)
	}
	must(t, renameFallback(d, "a", d, "b"))
	if readFile(t, filepath.Join(dir, "b")) != "A" || readFile(t, filepath.Join(dir, "taken")) != "OTHER" {
		t.Fatal("contents changed")
	}
	if _, err := os.Lstat(filepath.Join(dir, "a")); !os.IsNotExist(err) {
		t.Fatal("old name still there")
	}
}
