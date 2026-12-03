package local

import (
	"context"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// TestLinksOutsideAreNeverFollowed covers absolute and relative links to
// a file and a directory outside the source: they are listed, but no
// operation reads, writes or changes through them.
func TestLinksOutsideAreNeverFollowed(t *testing.T) {
	f := newFixture(t, false)
	must(t, os.Symlink(filepath.Join(f.outside, "secret"), filepath.Join(f.root, "abs")))
	must(t, os.Symlink("../outside/secret", filepath.Join(f.root, "rel")))
	must(t, os.Symlink(f.outside, filepath.Join(f.root, "absdir")))
	must(t, os.Symlink("../outside", filepath.Join(f.root, "reldir")))
	b := f.open(t)
	ctx := context.Background()

	for _, p := range []string{"/abs", "/rel"} {
		if _, err := readAll(t, b, p); err == nil {
			t.Fatalf("read %s through a link", p)
		}
		_, err := write(b, p, "x", files.WriteOptions{})
		wantCode(t, err, fault.UnsupportedOperation)
		wantCode(t, b.Chmod(ctx, p, 0o600), fault.UnsupportedOperation)
		if _, err := b.Stat(ctx, p, true); err == nil {
			t.Fatalf("stat %s followed a link out of the source", p)
		}
		e, err := b.Stat(ctx, p, false)
		if err != nil || !e.IsSymlink {
			t.Fatalf("lstat %s = %+v, %v", p, e, err)
		}
	}
	for _, p := range []string{"/absdir/secret", "/reldir/secret", "/reldir/../outside/secret"} {
		if _, err := readAll(t, b, p); err == nil {
			t.Fatalf("read %s through a directory link", p)
		}
		if _, err := write(b, p, "x", files.WriteOptions{}); err == nil {
			t.Fatalf("wrote %s through a directory link", p)
		}
		if err := b.Remove(ctx, p, false, files.Budget{}); err == nil {
			t.Fatalf("removed %s through a directory link", p)
		}
	}
	if _, err := b.OpenListing(ctx, "/absdir"); err == nil {
		t.Fatal("listed a directory outside through a link")
	}
	if err := b.Mkdir(ctx, "/reldir/new"); err == nil {
		t.Fatal("created a folder outside through a link")
	}
	if err := b.Rename(ctx, "/"+DefaultMarker, "/reldir/moved"); err == nil {
		t.Fatal("moved a file outside through a link")
	}
	// Deleting the links deletes the links only.
	must(t, b.Remove(ctx, "/absdir", true, files.Budget{}))
	must(t, b.Remove(ctx, "/rel", false, files.Budget{}))
	if readFile(t, filepath.Join(f.outside, "secret")) != "TOPSECRET" {
		t.Fatal("outside file changed")
	}
	if _, err := os.Lstat(filepath.Join(f.root, "absdir")); !os.IsNotExist(err) {
		t.Fatalf("link not removed: %v", err)
	}
}

func TestDotDotNeverClimbs(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	for _, p := range []string{"/../outside/secret", "/a/../../outside/secret", "/../data/secret_key"} {
		if got, err := readAll(t, b, p); err == nil {
			t.Fatalf("read %s = %q", p, got)
		}
	}
	if _, err := write(b, "/../outside/new", "x", files.WriteOptions{}); err == nil {
		t.Fatal("wrote above the root")
	}
	if _, err := os.Stat(filepath.Join(f.outside, "new")); !os.IsNotExist(err) {
		t.Fatal("file created outside")
	}
}

// TestSpecialFilesAreNeverOpened: a FIFO would block open(2) and a
// socket or device is no file; none is opened, and nothing blocks.
func TestSpecialFilesAreNeverOpened(t *testing.T) {
	f := newFixture(t, false)
	must(t, unix.Mkfifo(filepath.Join(f.root, "fifo"), 0o644))
	sock := filepath.Join(f.root, "sock")
	l, err := net.Listen("unix", sock)
	must(t, err)
	defer l.Close()
	b := f.open(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, p := range []string{"/fifo", "/sock"} {
		done := make(chan error, 1)
		go func() {
			r, err := b.Open(ctx, p, files.Range{Length: -1})
			if err == nil {
				r.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			wantCode(t, err, fault.UnsupportedOperation)
		case <-time.After(3 * time.Second):
			t.Fatalf("open %s blocked", p)
		}
		_, err := write(b, p, "x", files.WriteOptions{})
		wantCode(t, err, fault.UnsupportedOperation)
		wantCode(t, b.Chmod(ctx, p, 0o600), fault.UnsupportedOperation)
	}
	// A FIFO can still be listed, renamed and deleted.
	must(t, b.Rename(ctx, "/fifo", "/fifo2"))
	must(t, b.Remove(ctx, "/fifo2", false, files.Budget{}))
}

func TestDeviceFilesAreNeverOpened(t *testing.T) {
	f := newFixture(t, false)
	if err := unix.Mknod(filepath.Join(f.root, "null"), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3))); err != nil {
		t.Skipf("mknod needs privileges: %v", err)
	}
	b := f.open(t)
	_, err := b.Open(context.Background(), "/null", files.Range{Length: -1})
	wantCode(t, err, fault.UnsupportedOperation)
}

// TestHardlinkToOutsideFileIsReadable documents a limit of every
// path-based confinement: a hard link inside the source is the file. It
// can only be made by someone who can already reach both directories on
// the same file system; WebSSH never creates links.
func TestHardlinkToOutsideFileIsReadable(t *testing.T) {
	f := newFixture(t, false)
	if err := os.Link(filepath.Join(f.outside, "secret"), filepath.Join(f.root, "hard")); err != nil {
		t.Skipf("hard link: %v", err)
	}
	b := f.open(t)
	got, err := readAll(t, b, "/hard")
	if err != nil || got != "TOPSECRET" {
		t.Fatalf("read hard link = %q, %v", got, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
