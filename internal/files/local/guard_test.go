package local

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/files"
)

// failingStat makes fstatat fail with errno for the name victim.
func failingStat(t *testing.T, victim string, errno unix.Errno) {
	t.Helper()
	lowered(t, &fstatat, func(dir int, name string, st *unix.Stat_t, flags int) error {
		if name == victim {
			return errno
		}
		return unix.Fstatat(dir, name, st, flags)
	})
}

// A rename whose description of the source fails is refused: the guard
// never runs on an object that was not described, and the rename does
// not run without it.
func TestRenameFailsClosedWhenTheStatFails(t *testing.T) {
	for _, parent := range []string{"", "sub"} {
		f := newFixture(t, false)
		b := f.open(t)
		dir := plantAlias(t, f, filepath.Join(parent, "victim"))
		failingStat(t, "victim", unix.EIO)
		from := "/" + filepath.ToSlash(filepath.Join(parent, "victim"))
		if err := b.Rename(context.Background(), from, "/moved"); err == nil {
			t.Fatalf("%s renamed", from)
		}
		if err := b.Remove(context.Background(), from, true, files.Budget{}); err == nil {
			t.Fatalf("%s removed", from)
		}
		if err := b.Chmod(context.Background(), from, 0o700); err == nil {
			t.Fatalf("%s changed", from)
		}
		if _, err := os.Stat(filepath.Join(dir, "secret_key")); err != nil {
			t.Fatalf("%s: %v", from, err)
		}
	}
}

// A rename that waits for a busy source in vain changes nothing.
func TestRenameFailsClosedOnATimeout(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	dir := plantAlias(t, f, "victim")
	for range cap(f.src.lim.slots) {
		f.src.lim.slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1)
	defer cancel()
	err := b.Rename(ctx, "/victim", "/moved")
	for range cap(f.src.lim.slots) {
		<-f.src.lim.slots
	}
	if err == nil {
		t.Fatal("renamed")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
}

// changedMounts makes the mount table read differently from now on.
func changedMounts(t *testing.T, table string, err error) {
	t.Helper()
	lowered(t, &mountTable, func() ([]byte, error) { return []byte(table), err })
}

// A mount added after a clean scan may be DATA_DIR: before a folder is
// renamed the source is searched again, here finding it, and the source
// is blocked.
func TestMountChangeSearchesAgain(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	first := f.src.scan
	plantAlias(t, f, "appdata/webssh")
	changedMounts(t, "another mount table", nil)
	if err := b.Rename(context.Background(), "/appdata", "/moved"); err == nil {
		t.Fatal("renamed above DATA_DIR")
	}
	if f.src.scan == first || f.src.scan.result != scanFound {
		t.Fatalf("not searched again: %d", f.src.scan.result)
	}
	if _, err := os.Stat(filepath.Join(f.root, "appdata", "webssh", "secret_key")); err != nil {
		t.Fatal(err)
	}
}

// After a mount change that hides nothing, the change goes ahead once the
// source was searched again; without a readable mount table it is
// refused.
func TestMountChangeWithoutData(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	must(t, os.Mkdir(filepath.Join(f.root, "a"), 0o755))
	first := f.src.scan
	changedMounts(t, "another mount table", nil)
	must(t, b.Rename(context.Background(), "/a", "/b"))
	if f.src.scan == first || f.src.scan.result != scanClean {
		t.Fatal("not searched again")
	}
	changedMounts(t, "", errors.New("no mount table"))
	if err := b.Rename(context.Background(), "/b", "/c"); err != errUnverified {
		t.Fatalf("rename without a mount table: %v", err)
	}
}

// A source a later scan finds WebSSH's data in stops at once in every
// backend already open, a running read included.
func TestBlockedSourceStopsOpenBackends(t *testing.T) {
	f := newFixture(t, true)
	writeFile(t, filepath.Join(f.root, "file"), strings.Repeat("x", 1<<16))
	b := f.open(t)
	r, err := b.Open(context.Background(), "/file", files.Range{})
	must(t, err)
	defer r.Close()
	l, err := b.OpenListing(context.Background(), "/")
	must(t, err)
	defer l.Close()
	plantAlias(t, f, "appdata/webssh")
	f.src.scanMu.Lock()
	f.src.scan.stale = true
	f.src.scanMu.Unlock()
	if _, err := f.src.Open(context.Background()); err == nil {
		t.Fatal("opened")
	}
	if _, err := r.Read(make([]byte, 16)); !errors.Is(err, errClosed) {
		t.Errorf("read: %v", err)
	}
	if _, _, err := l.Next(context.Background(), 10); !errors.Is(err, errClosed) {
		t.Errorf("listing: %v", err)
	}
	if _, err := b.Stat(context.Background(), "/file", false); err == nil {
		t.Error("stat")
	}
	if _, err := b.Open(context.Background(), "/file", files.Range{}); err == nil {
		t.Error("open")
	}
	if _, err := b.resolve(context.Background(), "/file"); err == nil {
		t.Error("resolve")
	}
}

// Close and scans that start at the same time: no scan starts once Close
// waits, and every open returns.
func TestCloseWhileScansStart(t *testing.T) {
	f := newFixture(t, true)
	svc := NewService([]Definition{f.src.Def}, f.protected())
	src := svc.sources[0]
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				src.scanMu.Lock()
				src.scan = nil
				src.scanMu.Unlock()
				_ = src.Probe(context.Background())
			}
		})
	}
	svc.Close()
	wg.Wait()
	ok := src.group().start(func(context.Context) { t.Error("a scan started after Close") })
	if ok {
		t.Fatal("start accepted after Close")
	}
}

// A scan ended by Close records a reason of its own and logs nothing.
func TestCloseEndsScanQuietly(t *testing.T) {
	f := newFixture(t, true)
	svc := NewService([]Definition{f.src.Def}, f.protected())
	src := svc.sources[0]
	var buf bytes.Buffer
	src.logger = slog.New(slog.NewTextHandler(&buf, nil))
	entered, release := make(chan struct{}), make(chan struct{})
	lowered(t, &mountTable, func() ([]byte, error) {
		close(entered)
		<-release
		return nil, io.EOF
	})
	opened := make(chan error, 1)
	go func() { _, err := src.Open(context.Background()); opened <- err }()
	<-entered
	closed := make(chan struct{})
	go func() { svc.Close(); close(closed) }()
	<-svc.scans.life.Done() // Close cancels the scan, then waits for it
	close(release)
	<-closed
	<-opened
	if src.settled == nil || src.settled.report.where != whyShutdown {
		t.Fatalf("outcome %+v", src.settled)
	}
	if strings.Contains(buf.String(), "not checked completely") {
		t.Fatalf("log: %s", buf.String())
	}
}

// The check that keeps the marker file of the source unchanged fails
// closed: when the entry or the marker cannot be described, nothing in
// the root is renamed.
func TestMarkerCheckFailsClosed(t *testing.T) {
	for _, victim := range []string{"old", DefaultMarker} {
		f := newFixture(t, false)
		b := f.open(t)
		writeFile(t, filepath.Join(f.root, "old"), "o")
		failingStat(t, victim, unix.EIO)
		if err := b.Rename(context.Background(), "/old", "/renamed"); err == nil {
			t.Errorf("stat of %s fails: renamed", victim)
		}
		if _, err := os.Lstat(filepath.Join(f.root, "old")); err != nil {
			t.Errorf("stat of %s fails: %v", victim, err)
		}
	}
}

// plantGoAlias is plantAlias with the marker where DATA_DIR keeps it, in
// its go folder: the folder above counts as marked.
func plantGoAlias(t *testing.T, f *fixture, rel string) string {
	t.Helper()
	dir := plantAlias(t, f, rel)
	must(t, os.Mkdir(filepath.Join(dir, InstanceDir), 0o700))
	must(t, os.Rename(filepath.Join(dir, InstanceMarker), filepath.Join(dir, InstanceDir, InstanceMarker)))
	return dir
}

// DATA_DIR with its marker in go/, seen through another file system, is
// refused like one with the marker at its root: by the scan, and on each
// access to a folder that appears later.
func TestInstanceMarkerInGoFolder(t *testing.T) {
	f := newFixture(t, false)
	plantGoAlias(t, f, "appdata/webssh")
	if _, err := f.src.Open(context.Background()); err == nil || f.src.Status().State != StateBlocked {
		t.Fatalf("open: %v, state %s", err, f.src.Status().State)
	}
	g := newFixture(t, false)
	b := g.open(t)
	plantGoAlias(t, g, "later/webssh")
	refusesProtected(t, b, "/later/webssh", "secret_key", false)
	if err := b.Rename(context.Background(), "/later/webssh", "/moved"); err == nil {
		t.Fatal("renamed")
	}
	// A go folder that is a link is not followed.
	h := newFixture(t, false)
	elsewhere := plantGoAlias(t, h, "elsewhere")
	must(t, os.Mkdir(filepath.Join(h.root, "x"), 0o755))
	must(t, os.Symlink(filepath.Join(elsewhere, InstanceDir), filepath.Join(h.root, "x", InstanceDir)))
	must(t, os.RemoveAll(elsewhere))
	h.open(t)
}

// Reading the marker fails other than with a missing permission: nothing
// is decided on it. The scan counts the folder as not searched (partial),
// a change of it is refused and it cannot be entered.
func TestInstanceMarkerReadErrorFailsClosed(t *testing.T) {
	for name, fail := range map[string]func(int, *unix.Stat_t) ([]byte, error){
		"io":      func(int, *unix.Stat_t) ([]byte, error) { return nil, unix.EIO },
		"swapped": func(int, *unix.Stat_t) ([]byte, error) { return nil, errNotRegular },
		"short":   func(int, *unix.Stat_t) ([]byte, error) { return []byte("abc"), nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, false)
			must(t, os.Mkdir(filepath.Join(f.root, "odd"), 0o755))
			writeFile(t, filepath.Join(f.root, "odd", InstanceMarker), strings.Repeat("0", tokenLen))
			writeFile(t, filepath.Join(f.root, "odd", "file"), "x")
			lowered(t, &readMarker, fail)
			b := f.open(t)
			if f.src.scan.result != scanPartial || !f.src.scan.hidden[mustIdent(t, filepath.Join(f.root, "odd"))] {
				t.Fatalf("scan %d", f.src.scan.result)
			}
			if err := b.Rename(context.Background(), "/odd", "/moved"); err == nil {
				t.Error("renamed")
			}
			if _, err := readAll(t, b, "/odd/file"); err == nil {
				t.Error("read inside")
			}
		})
	}
	// A marker the process may not read decides by its owner, as before.
	lowered(t, &readMarker, func(int, *unix.Stat_t) ([]byte, error) { return nil, unix.EACCES })
	f := newFixture(t, false)
	must(t, os.Mkdir(filepath.Join(f.root, "own"), 0o755))
	writeFile(t, filepath.Join(f.root, "own", InstanceMarker), strings.Repeat("0", tokenLen))
	f.open(t)
	if f.src.scan.result != scanClean {
		t.Fatalf("own unreadable marker: scan %d", f.src.scan.result)
	}
}
