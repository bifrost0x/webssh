package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	json "encoding/json/v2"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
)

// lowered sets a scan bound for one test.
func lowered[T any](t *testing.T, v *T, to T) {
	t.Helper()
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

// logged gives the source of f a logger that writes into the buffer.
func logged(f *fixture) *bytes.Buffer {
	var buf bytes.Buffer
	f.src.logger = slog.New(slog.NewTextHandler(&buf, nil))
	return &buf
}

// A source that contains WebSSH's data, here through another file system
// two levels down, is refused as a whole and the log names the folder.
func TestDiscoveryBlocksASourceWithData(t *testing.T) {
	f := newFixture(t, false)
	plantAlias(t, f, "appdata/webssh")
	logs := logged(f)
	_, err := f.src.Open(context.Background())
	wantCode(t, err, fault.SourceUnavailable)
	if st := f.src.Status().State; st != StateBlocked {
		t.Fatalf("state %s", st)
	}
	if !strings.Contains(logs.String(), "found=appdata/webssh") || !strings.Contains(logs.String(), "source=share") {
		t.Fatalf("log: %s", logs.String())
	}
	// The outcome is kept: the next open is refused without a new scan.
	if _, err := f.src.Open(context.Background()); err == nil {
		t.Fatal("opened on the second try")
	}
	if f.src.Probe(context.Background()).State != StateBlocked {
		t.Fatal("the probe does not show it blocked")
	}
}

func TestDiscoveryCleanSource(t *testing.T) {
	f := newFixture(t, false)
	must(t, os.MkdirAll(filepath.Join(f.root, "a", "b", "c"), 0o755))
	// A link to a folder with the marker is not followed.
	elsewhere := filepath.Join(f.base, "elsewhere")
	must(t, os.Mkdir(elsewhere, 0o755))
	writeFile(t, filepath.Join(elsewhere, InstanceMarker), string(f.token))
	must(t, os.Symlink("../../elsewhere", filepath.Join(f.root, "a", "link")))
	// A marker without the token is no reason to block.
	writeFile(t, filepath.Join(f.root, "a", InstanceMarker), strings.Repeat("0", tokenLen))
	logs := logged(f)
	b := f.open(t)
	if st := f.src.Status().State; st != StateReady || f.src.scan.result != scanClean {
		t.Fatalf("state %s, scan %d", st, f.src.scan.result)
	}
	if logs.Len() != 0 {
		t.Fatalf("log: %s", logs.String())
	}
	must(t, b.Rename(context.Background(), "/a/b", "/a/b2"))
}

// refusesFolderChanges checks a source whose scan is incomplete: folders
// cannot be renamed, removed or changed, files and new folders work.
func refusesFolderChanges(t *testing.T, b *Backend, dir string) {
	t.Helper()
	ctx := context.Background()
	for what, err := range map[string]error{
		"rename": b.Rename(ctx, dir, "/moved"),
		"chmod":  b.Chmod(ctx, dir, 0o700),
		"remove": b.Remove(ctx, dir, true, files.Budget{}),
	} {
		if err != errUnverified && err != errUncheckable {
			t.Errorf("%s of %s: %v, want a refusal", what, dir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(b.src.Def.Path, dir)); err != nil {
		t.Fatalf("%s changed: %v", dir, err)
	}
	must(t, b.Mkdir(ctx, "/new-folder"))
	if err := b.Remove(ctx, "/new-folder", false, files.Budget{}); err != errUnverified {
		t.Errorf("rmdir: %v", err)
	}
	if _, err := write(b, "/file", "x", files.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	must(t, b.Rename(ctx, "/file", "/file2"))
	must(t, b.Chmod(ctx, "/file2", 0o600))
	must(t, b.Remove(ctx, "/file2", false, files.Budget{}))
}

// Beyond a bound the source opens as unverified: protected on each
// access, with folder changes refused, and the log and the status say why.
func TestDiscoveryIncomplete(t *testing.T) {
	for name, lower := range map[string]func(t *testing.T){
		"folders": func(t *testing.T) { lowered(t, &scanMaxDirs, 3) },
		"time":    func(t *testing.T) { lowered(t, &scanTimeout, time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			lower(t)
			f := newFixture(t, false)
			plantAlias(t, f, "a/b/c/webssh")
			for _, d := range []string{"x1", "x2", "x3", "x4"} {
				must(t, os.Mkdir(filepath.Join(f.root, d), 0o755))
			}
			logs := logged(f)
			b := f.open(t)
			st := f.src.Status()
			if st.State != StateUnverified || st.Note == "" || !strings.Contains(logs.String(), "not checked completely") {
				t.Fatalf("status %+v, log %s", st, logs.String())
			}
			refusesProtected(t, b, "/a/b/c/webssh", "secret_key", false)
			refusesFolderChanges(t, b, "/x1")
		})
	}
}

// A user who makes more folders than the scan may search gets an
// unverified source, not one in which a folder above DATA_DIR can be
// moved.
func TestDiscoveryManyFoldersRefuseRenames(t *testing.T) {
	lowered(t, &scanMaxDirs, 20)
	f := newFixture(t, false)
	for i := range 25 {
		must(t, os.Mkdir(filepath.Join(f.root, fmt.Sprintf("d%02d", i)), 0o755))
	}
	plantAlias(t, f, "appdata/webssh")
	b, err := f.src.Open(context.Background())
	if err != nil {
		if f.src.Status().State != StateBlocked {
			t.Fatalf("open: %v", err)
		}
		return // found within the bounds
	}
	defer b.Close()
	if st := f.src.Status().State; st != StateUnverified {
		t.Fatalf("state %s", st)
	}
	refusesFolderChanges(t, b, "/appdata")
}

// The scan has no depth limit: DATA_DIR twelve levels down is found, and
// a deep tree without it is clean.
func TestDiscoveryHasNoDepthLimit(t *testing.T) {
	deep := filepath.Join("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k")
	f := newFixture(t, false)
	plantAlias(t, f, filepath.Join(deep, "webssh"))
	if _, err := f.src.Open(context.Background()); err == nil || f.src.Status().State != StateBlocked {
		t.Fatalf("open: %v, state %s", err, f.src.Status().State)
	}
	g := newFixture(t, false)
	must(t, os.MkdirAll(filepath.Join(g.root, deep, "l"), 0o755))
	g.open(t)
	if g.src.scan.result != scanClean {
		t.Fatalf("scan %d %q", g.src.scan.result, g.src.scan.where)
	}
}

// A folder the process cannot search could be an alias of DATA_DIR that
// hides its content: the search is incomplete and the folder cannot be
// renamed.
func TestDiscoveryUnsearchableFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches every directory")
	}
	f := newFixture(t, false)
	locked := filepath.Join(f.root, "locked")
	must(t, os.Mkdir(locked, 0o755))
	must(t, os.Chmod(locked, 0o200))
	defer os.Chmod(locked, 0o755)
	b := f.open(t)
	if f.src.scan.result != scanIncomplete || f.src.scan.where != "unreadable folder locked" {
		t.Fatalf("scan %d %q", f.src.scan.result, f.src.scan.where)
	}
	refusesFolderChanges(t, b, "/locked")
}

// An incomplete outcome is searched again on an open after rescanAfter,
// not before; a clean one is kept.
func TestDiscoveryRescanBackoff(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	lowered(t, &scanNow, func() time.Time { return now })
	lowered(t, &scanMaxDirs, 2)
	f := newFixture(t, false)
	for _, d := range []string{"a", "b", "c"} {
		must(t, os.Mkdir(filepath.Join(f.root, d), 0o755))
	}
	f.open(t)
	first := f.src.scan
	if first.result != scanIncomplete {
		t.Fatalf("scan %d", first.result)
	}
	scanMaxDirs = 100
	now = now.Add(rescanAfter - time.Second)
	f.open(t)
	if f.src.scan != first {
		t.Fatal("searched again before rescanAfter")
	}
	now = now.Add(2 * time.Second)
	b := f.open(t)
	if f.src.scan == first || f.src.scan.result != scanClean || f.src.Status().State != StateReady {
		t.Fatalf("scan %d, state %s", f.src.scan.result, f.src.Status().State)
	}
	must(t, b.Rename(context.Background(), "/a", "/a2"))
	clean := f.src.scan
	now = now.Add(24 * time.Hour)
	f.open(t)
	if f.src.scan != clean {
		t.Fatal("a clean outcome was searched again")
	}
}

// subfolders keeps the folders read before an error and returns it; the
// scan then counts the folder as not searched.
func TestSubfolders(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Mkdir(filepath.Join(dir, "sub"), 0o755))
	writeFile(t, filepath.Join(dir, "file"), "")
	entries, err := os.ReadDir(dir)
	must(t, err)
	boom := errors.New("read failed")
	calls := 0
	dirs, truncated, err := subfolders(func(int) ([]fs.DirEntry, error) {
		calls++
		if calls == 1 {
			return entries, nil
		}
		return nil, boom
	})
	if !errors.Is(err, boom) || truncated || len(dirs) != 1 || dirs[0] != "sub" {
		t.Fatalf("dirs %v, truncated %v, err %v", dirs, truncated, err)
	}
	dirs, _, err = subfolders(func(int) ([]fs.DirEntry, error) { return entries, io.EOF })
	if err != nil || len(dirs) != 1 {
		t.Fatalf("dirs %v, err %v", dirs, err)
	}
	lowered(t, &scanMaxDirs, 0)
	if _, truncated, _ := subfolders(func(int) ([]fs.DirEntry, error) { return entries, nil }); !truncated {
		t.Fatal("not truncated beyond scanMaxDirs")
	}
}

// An open that gives up while the scan runs is answered as still being
// checked, and records no state.
func TestDiscoveryWaitIsBounded(t *testing.T) {
	f := newFixture(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	sc := &scan{root: mustIdent(t, f.root), done: make(chan struct{})}
	f.src.scan = sc
	if _, err := f.src.Open(ctx); !errors.Is(err, errStillChecked) {
		t.Fatalf("open during the scan: %v", err)
	}
	if st := f.src.Status().State; st != StateUnknown {
		t.Fatalf("state %s", st)
	}
	f.src.settle(sc, scanClean, "", currentMounts())
	if _, err := f.src.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// The root is opened for a scan without holding the lock: an open of
// the source waiting for a slot of a busy limiter does not block others.
func TestDiscoveryOpensOutsideTheLock(t *testing.T) {
	f := newFixture(t, true)
	b := f.open(t)
	o := opened{root: b.root, set: b.set, id: b.rootID}
	f.src.scanMu.Lock()
	f.src.scan = nil
	f.src.scanMu.Unlock()
	entered, release := make(chan struct{}), make(chan struct{})
	lowered(t, &openScanRoot, func(o opened) (*os.File, error) {
		close(entered)
		<-release
		return o.root.OpenFile(".", os.O_RDONLY, 0)
	})
	done := make(chan *scan, 1)
	go func() {
		sc, err := f.src.scanOf(context.Background(), o)
		if err != nil {
			t.Error(err)
		}
		done <- sc
	}()
	<-entered
	locked := f.src.scanMu.TryLock()
	if locked {
		f.src.scanMu.Unlock()
	}
	close(release)
	if sc := <-done; sc != nil {
		<-sc.done // no scan outlives the test
	}
	if !locked {
		t.Fatal("the lock is held while the root is opened")
	}
}

// The administration view shows an unverified source and why.
func TestStatusShowsUnverified(t *testing.T) {
	lowered(t, &scanMaxDirs, 1)
	f := newFixture(t, true)
	must(t, os.Mkdir(filepath.Join(f.root, "a"), 0o755))
	must(t, os.Mkdir(filepath.Join(f.root, "b"), 0o755))
	svc := NewService([]Definition{f.src.Def}, f.protected())
	defer svc.Close()
	h := &HTTP{Service: svc, Enabled: true, Configured: true}
	req := httptest.NewRequest(http.MethodGet, "/admin/api/local-sources", nil)
	req = req.WithContext(principal.With(req.Context(), principal.Principal{UserID: 1, SessionID: "s", Username: "boss",
		IsAdmin: true}))
	rec := httptest.NewRecorder()
	h.status(rec, req)
	var out struct {
		Sources []struct {
			State string `json:"state"`
			Note  string `json:"state_note"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Sources) != 1 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if out.Sources[0].State != "unverified" || out.Sources[0].Note != "folder limit" {
		t.Fatalf("%s", rec.Body.String())
	}
}
