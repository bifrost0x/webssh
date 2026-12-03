package local

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// The mount under a source goes away during an upload (umount -l) or
// another file system is mounted over it: the upload fails instead of
// reporting success for a file nobody can see, leaves nothing behind,
// and the source is closed, so later changes of the session fail too.
func TestUploadFailsWhenTheDirectoryIsReplaced(t *testing.T) {
	f := newFixture(t, false)
	b := f.open(t)
	g := &gatedReader{first: []byte("first"), rest: []byte("second"), gate: make(chan struct{}), read: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := b.Write(context.Background(), "/up", g, files.WriteOptions{Size: int64(len("firstsecond"))})
		done <- err
	}()
	<-g.read
	// Another directory, marker included, now sits at the path.
	moved := filepath.Join(f.base, "detached")
	must(t, os.Rename(f.root, moved))
	must(t, os.Mkdir(f.root, 0o755))
	writeFile(t, filepath.Join(f.root, DefaultMarker), "")
	close(g.gate)
	err := <-done
	wantCode(t, err, fault.SourceUnavailable)
	for _, dir := range []string{moved, f.root} {
		if _, err := os.Stat(filepath.Join(dir, "up")); !os.IsNotExist(err) {
			t.Fatalf("published in %s", dir)
		}
		if left := stagingLeft(t, dir); len(left) != 0 {
			t.Fatalf("staging left in %s: %v", dir, left)
		}
	}
	select {
	case <-b.Done():
	default:
		t.Fatal("the source was not ended")
	}
	wantCode(t, b.Mkdir(context.Background(), "/later"), fault.SourceUnavailable)
	// Opening again checks the new directory from the start.
	b2, err := f.src.Open(context.Background())
	must(t, err)
	defer b2.Close()
	_, err = write(b2, "/again", "x", files.WriteOptions{})
	must(t, err)
	if readFile(t, filepath.Join(f.root, "again")) != "x" {
		t.Fatal("write after the new open went elsewhere")
	}
}

// Every change checks the path, not only an upload: a source whose
// directory disappeared or lost its marker refuses mkdir, rename, delete
// and chmod, and the admin view shows why.
func TestChangesRefusedWhenTheDirectoryIsGone(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(f *fixture)
		state  State
	}{
		{"marker removed", func(f *fixture) { must(t, os.Remove(filepath.Join(f.root, DefaultMarker))) }, StateMarkerMissing},
		{"path gone", func(f *fixture) { must(t, os.Rename(f.root, filepath.Join(f.base, "gone"))) }, StateMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := map[string]func(b *Backend) error{
				"mkdir":  func(b *Backend) error { return b.Mkdir(context.Background(), "/d") },
				"rename": func(b *Backend) error { return b.Rename(context.Background(), "/a", "/b") },
				"remove": func(b *Backend) error { return b.Remove(context.Background(), "/a", false, files.Budget{}) },
				"chmod":  func(b *Backend) error { return b.Chmod(context.Background(), "/a", 0o600) },
			}
			for op, run := range ops {
				f := newFixture(t, false)
				writeFile(t, filepath.Join(f.root, "a"), "A")
				b := f.open(t)
				tc.break_(f)
				wantCode(t, run(b), fault.SourceUnavailable)
				if st := f.src.Status().State; st != tc.state {
					t.Fatalf("%s: state = %s", op, st)
				}
			}
		})
	}
}

// mountTmpfs mounts an empty tmpfs on dir with the marker in it.
func mountTmpfs(t *testing.T, dir string, flags uintptr) {
	t.Helper()
	requireMount(t, unix.Mount("tmpfs", dir, "tmpfs", 0, "size=8m"))
	writeFile(t, filepath.Join(dir, DefaultMarker), "")
	if flags != 0 {
		must(t, unix.Mount("", dir, "", unix.MS_REMOUNT|flags, ""))
	}
}

// The real case behind TestUploadFailsWhenTheDirectoryIsReplaced: the
// network share is lazily unmounted while a file is uploaded. The upload
// fails and the empty mount point stays empty.
func TestUploadFailsWhenTheMountIsDetached(t *testing.T) {
	base := t.TempDir()
	mnt := filepath.Join(base, "mnt")
	must(t, os.Mkdir(mnt, 0o755))
	must(t, os.Mkdir(filepath.Join(base, "data"), 0o700))
	mountTmpfs(t, mnt, 0)
	defer unmount(mnt)
	src := NewSource(Definition{ID: "m", Name: "M", Path: mnt, Marker: DefaultMarker, MaxOperations: 4,
		OperationTimeout: 10 * time.Second}, Protected{Trees: []string{filepath.Join(base, "data")}})
	b, err := src.Open(context.Background())
	must(t, err)
	defer b.Close()
	g := &gatedReader{first: []byte("first"), rest: []byte("second"), gate: make(chan struct{}), read: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := b.Write(context.Background(), "/up", g, files.WriteOptions{Size: int64(len("firstsecond"))})
		done <- err
	}()
	<-g.read
	unmount(mnt)
	close(g.gate)
	wantCode(t, <-done, fault.SourceUnavailable)
	if entries, _ := os.ReadDir(mnt); len(entries) != 0 {
		t.Fatalf("the mount point changed: %v", entries)
	}
	if st := src.Status().State; st != StateMarkerMissing {
		t.Fatalf("state = %s", st)
	}
}

// A read-write source on a file system mounted read-only is shown as
// such on the administration page; a read-only source is not flagged.
func TestMountedReadOnlyIsShown(t *testing.T) {
	base := t.TempDir()
	mnt := filepath.Join(base, "mnt")
	must(t, os.Mkdir(mnt, 0o755))
	must(t, os.Mkdir(filepath.Join(base, "data"), 0o700))
	mountTmpfs(t, mnt, unix.MS_RDONLY)
	defer unmount(mnt)
	p := Protected{Trees: []string{filepath.Join(base, "data")}}
	for _, readOnly := range []bool{false, true} {
		src := NewSource(Definition{ID: "m", Name: "M", Path: mnt, ReadOnly: readOnly, Marker: DefaultMarker, MaxOperations: 4,
			OperationTimeout: 10 * time.Second}, p)
		st := src.Probe(context.Background())
		if st.State != StateReady || st.MountedReadOnly == readOnly {
			t.Fatalf("read-only %v: %+v", readOnly, st)
		}
	}
	writable := NewSource(Definition{ID: "w", Name: "W", Path: t.TempDir(), MaxOperations: 4, OperationTimeout: 10 * time.Second}, p)
	if st := writable.Probe(context.Background()); st.State != StateReady || st.MountedReadOnly {
		t.Fatalf("writable directory: %+v", st)
	}
}

// The folder of an upload is moved out of the source while the content
// is written: nothing is published there, the outside stays unchanged.
func TestUploadRefusedWhenItsFolderLeftTheSource(t *testing.T) {
	f := newFixture(t, false)
	must(t, os.Mkdir(filepath.Join(f.root, "dir"), 0o755))
	b := f.open(t)
	g := &gatedReader{first: []byte("first"), rest: []byte("second"), gate: make(chan struct{}), read: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := b.Write(context.Background(), "/dir/up", g, files.WriteOptions{Size: int64(len("firstsecond"))})
		done <- err
	}()
	<-g.read
	moved := filepath.Join(f.outside, "dir")
	must(t, os.Rename(filepath.Join(f.root, "dir"), moved))
	close(g.gate)
	wantCode(t, <-done, fault.SourceChanged)
	if entries, _ := os.ReadDir(moved); len(entries) != 0 {
		t.Fatalf("written outside the source: %v", entries)
	}
}
