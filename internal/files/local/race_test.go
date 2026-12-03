package local

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/files"
)

// swapper replaces a directory of the source by a link to the outside
// directory and back, as fast as it can, until stopped: a local user
// racing every operation of WebSSH.
func swapper(t *testing.T, f *fixture, name string) (stop func()) {
	t.Helper()
	dir := filepath.Join(f.root, name)
	parked := filepath.Join(f.root, "."+name+"-parked")
	link := filepath.Join(f.root, "."+name+"-link")
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			_ = os.Symlink(f.outside, link)
			_ = os.Rename(dir, parked)
			_ = os.Rename(link, dir)
			_ = os.Rename(dir, link)
			_ = os.Rename(parked, dir)
		}
	})
	return func() { close(done); wg.Wait() }
}

// outsideUnchanged checks the outside directory holds only its secret,
// unchanged, with its permission bits.
func outsideUnchanged(t *testing.T, f *fixture) {
	t.Helper()
	entries, err := os.ReadDir(f.outside)
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != "secret" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("outside directory changed: %v", names)
	}
	info, err := os.Stat(filepath.Join(f.outside, "secret"))
	must(t, err)
	if info.Mode().Perm() != 0o644 || readFile(t, filepath.Join(f.outside, "secret")) != "TOPSECRET" {
		t.Fatalf("outside secret changed: %v", info.Mode())
	}
	if info, _ := os.Stat(f.outside); info.Mode().Perm() != 0o755 {
		t.Fatalf("outside directory mode changed: %v", info.Mode())
	}
}

// TestSymlinkRaces runs every operation against a directory that is
// swapped for a link to the outside while the operation runs. Operations
// may fail; none may read the outside secret or change the outside.
func TestSymlinkRaces(t *testing.T) {
	f := newFixture(t, false)
	dir := filepath.Join(f.root, "d")
	must(t, os.Mkdir(dir, 0o755))
	writeFile(t, filepath.Join(dir, "secret"), "inside")
	b := f.open(t)
	ctx := context.Background()
	stop := swapper(t, f, "d")
	deadline := time.Now().Add(1500 * time.Millisecond)
	for i := 0; time.Now().Before(deadline); i++ {
		if got, err := readAll(t, b, "/d/secret"); err == nil && got == "TOPSECRET" {
			stop()
			t.Fatal("read the outside secret through a swapped directory")
		}
		_, _ = write(b, "/d/secret", "overwritten", files.WriteOptions{})
		_, _ = write(b, "/d/new", "new", files.WriteOptions{Exclusive: true})
		_ = b.Mkdir(ctx, "/d/sub")
		_ = b.Chmod(ctx, "/d/secret", 0o600)
		_ = b.Chmod(ctx, "/d", 0o700)
		_ = b.Rename(ctx, "/d/secret", "/moved")
		_ = b.Rename(ctx, "/moved", "/d/secret")
		_ = b.Remove(ctx, "/d/new", false, files.Budget{})
		_ = b.Remove(ctx, "/d/sub", true, files.Budget{})
		_ = b.Walk(ctx, "/d", files.Budget{}, func(e files.Entry) error {
			if strings.Contains(e.Path, "outside") {
				t.Errorf("walk entered the outside: %s", e.Path)
			}
			return nil
		})
		if l, err := b.OpenListing(ctx, "/d"); err == nil {
			_, _, _ = l.Next(ctx, 100)
			_ = l.Close()
		}
	}
	stop()
	outsideUnchanged(t, f)
}

// TestRecursiveDeleteRace swaps a subdirectory of a tree being deleted
// for a link to the outside: the delete removes the link at most.
func TestRecursiveDeleteRace(t *testing.T) {
	f := newFixture(t, false)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		tree := filepath.Join(f.root, "tree")
		_ = os.RemoveAll(tree)
		must(t, os.MkdirAll(filepath.Join(tree, "d"), 0o755))
		for i := range 20 {
			writeFile(t, filepath.Join(tree, "d", "f"+string(rune('a'+i))), "x")
		}
		b := f.open(t)
		stopCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				select {
				case <-stopCh:
					return
				default:
				}
				_ = os.Rename(filepath.Join(tree, "d"), filepath.Join(f.root, "parked"))
				_ = os.Symlink(f.outside, filepath.Join(tree, "d"))
				_ = os.Remove(filepath.Join(tree, "d"))
				_ = os.Rename(filepath.Join(f.root, "parked"), filepath.Join(tree, "d"))
			}
		})
		_ = b.Remove(context.Background(), "/tree", true, files.Budget{})
		close(stopCh)
		wg.Wait()
		_ = os.RemoveAll(filepath.Join(f.root, "parked"))
		outsideUnchanged(t, f)
	}
}

// TestWriteRaceOnTarget swaps the target of a replacement for a link to
// the outside secret: the rename replaces the link itself, never the
// file it points to.
func TestWriteRaceOnTarget(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	target := filepath.Join(f.root, "t")
	link := filepath.Join(f.root, ".t-link")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		writeFile(t, target, "inside")
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = os.Symlink(filepath.Join(f.outside, "secret"), link)
			_ = os.Rename(link, target)
		}()
		_, _ = write(b, "/t", "replaced", files.WriteOptions{})
		<-done
		_ = os.Remove(target)
		outsideUnchanged(t, f)
	}
	var mode fs.FileMode
	if info, err := os.Lstat(filepath.Join(f.outside, "secret")); err == nil {
		mode = info.Mode()
	}
	if !mode.IsRegular() {
		t.Fatal("outside secret replaced")
	}
}
