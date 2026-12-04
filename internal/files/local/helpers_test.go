package local

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// fixture is a configured source in a temporary directory, with a data
// directory and an outside directory next to it.
type fixture struct {
	base    string // parent of everything
	root    string // the source directory
	outside string // a directory beside the source
	data    string // the protected data directory
	token   []byte // the instance token, in data's marker
	src     *Source
}

func newFixture(t *testing.T, readOnly bool) *fixture {
	t.Helper()
	base := t.TempDir()
	f := &fixture{base: base, root: filepath.Join(base, "share"), outside: filepath.Join(base, "outside"),
		data: filepath.Join(base, "data")}
	for _, d := range []string{f.root, f.outside, f.data} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(f.root, DefaultMarker), "")
	writeFile(t, filepath.Join(f.outside, "secret"), "TOPSECRET")
	writeFile(t, filepath.Join(f.data, "secret_key"), "KEY")
	f.token = NewInstanceToken()
	if err := WriteInstanceMarker(f.data, f.token); err != nil {
		t.Fatal(err)
	}
	f.src = NewSource(Definition{ID: "share", Name: "Share", Path: f.root, ReadOnly: readOnly, Marker: DefaultMarker,
		MaxOperations: 8, OperationTimeout: 10 * time.Second}, f.protected())
	return f
}

func (f *fixture) protected() Protected {
	return Protected{Trees: []string{f.data}, System: DefaultSystem, Exact: DefaultExact, Token: f.token}
}

func (f *fixture) open(t *testing.T) *Backend {
	t.Helper()
	b, err := f.src.Open(context.Background())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantCode(t *testing.T, err error, code fault.Code) {
	t.Helper()
	if got := fault.CodeOf(err); got != code {
		t.Fatalf("code = %q (%v), want %q", got, err, code)
	}
}

func readAll(t *testing.T, b *Backend, p string) (string, error) {
	t.Helper()
	r, err := b.Open(context.Background(), p, files.Range{Length: -1})
	if err != nil {
		return "", err
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	return string(data), err
}

func write(b *Backend, p, content string, o files.WriteOptions) (files.WriteResult, error) {
	if o.Size == 0 {
		o.Size = int64(len(content))
	}
	return b.Write(context.Background(), p, strings.NewReader(content), o)
}

// stagingLeft lists staging files in dir.
func stagingLeft(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, ".webssh-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func listNames(t *testing.T, b *Backend, p string) []string {
	t.Helper()
	l, err := b.OpenListing(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var names []string
	for {
		entries, more, err := l.Next(context.Background(), 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, e.Name)
		}
		if !more {
			return names
		}
	}
}

func bindMount(from, to string) error { return unix.Mount(from, to, "", unix.MS_BIND, "") }

func unmount(p string) { _ = unix.Unmount(p, unix.MNT_DETACH) }

func removeMarker(f *fixture) error { return os.Remove(filepath.Join(f.root, DefaultMarker)) }

// requireMount skips a test that needs a mount namespace when the first
// mount fails, unless WEBSSH_TEST_MOUNTS=require (CI runs these tests as
// root): then the skip is a failure.
func requireMount(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if os.Getenv("WEBSSH_TEST_MOUNTS") == "require" {
		t.Fatalf("bind mount: %v", err)
	}
	t.Skipf("bind mount needs privileges (unshare -rm or root): %v", err)
}
