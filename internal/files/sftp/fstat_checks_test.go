package sftp

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// chmodRuled inspects root/f (mode 0640) and then runs ChmodExpect to
// target behind fstat; change rewrites the n-th LSTAT of f after the
// inspection (1: the check in chmod, 2: the handle check, 3: the check
// after the change).
func chmodRuled(t *testing.T, fstat func(uint32) uint32, n int, change func(*statAnswer), target os.FileMode) (string, error) {
	t.Helper()
	var mu sync.Mutex
	seen := -1
	b, root := newRuled(t, Options{ChmodEnabled: true}, statRules{fstat: fstat,
		lstat: func(p string, a *statAnswer) {
			mu.Lock()
			defer mu.Unlock()
			if filepath.Base(p) != "f" || seen < 0 {
				return
			}
			if seen++; seen == n {
				change(a)
			}
		}})
	p := root + "/f"
	put(t, p, []byte("x"), 0o640)
	e, err := b.Stat(ctx(t), p, false)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	seen = 0
	mu.Unlock()
	return p, b.ChmodExpect(ctx(t), p, target, e)
}

// The handle check accepts LSTAT only when it shows the inspected object
// and agrees with the handle: other bits, mtime or owner are refused, and
// so is a writable path behind a read-only handle.
func TestChmodHandleCheckUsesLstat(t *testing.T) {
	cases := map[string]struct {
		fstat  func(uint32) uint32
		change func(*statAnswer)
	}{
		"other bits":       {windowsFstat, func(a *statAnswer) { a.mode = a.mode&^0o777 | 0o600 }},
		"other mtime":      {windowsFstat, func(a *statAnswer) { a.mtime++ }},
		"other owner":      {windowsFstat, func(a *statAnswer) { a.uid++ }},
		"read-only handle": {func(m uint32) uint32 { return m&^0o7777 | 0o444 }, func(*statAnswer) {}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p, err := chmodRuled(t, c.fstat, 2, c.change, 0o600)
			wantCode(t, err, fault.MetadataChanged)
			if got := perm(t, p); got != 0o640 {
				t.Fatalf("mode changed to %o", got)
			}
		})
	}
}

// After the change, LSTAT must show the target bits on the object behind
// the handle.
func TestChmodAfterCheckUsesLstat(t *testing.T) {
	cases := map[string]func(*statAnswer){
		"other bits":  func(a *statAnswer) { a.mode = a.mode&^0o777 | 0o644 },
		"other mtime": func(a *statAnswer) { a.mtime++ },
		"other owner": func(a *statAnswer) { a.uid++ },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := chmodRuled(t, windowsFstat, 3, change, 0o600)
			wantCode(t, err, fault.ModeMismatch)
		})
	}
}

// A server that reports the bits on FSTAT is never checked against LSTAT
// (the Windows handling changes nothing there): a handle with other bits than the
// inspection, or than the target after the change, is refused even when
// LSTAT shows what was expected.
func TestFstatWithBitsIgnoresLstat(t *testing.T) {
	t.Run("handle check", func(t *testing.T) {
		other := func(m uint32) uint32 { return m&^0o7777 | 0o600 }
		p, err := chmodRuled(t, other, 0, nil, 0o600)
		wantCode(t, err, fault.MetadataChanged)
		if got := perm(t, p); got != 0o640 {
			t.Fatalf("mode changed to %o", got)
		}
	})
	t.Run("after the change", func(t *testing.T) {
		calls := 0
		var mu sync.Mutex
		second := func(m uint32) uint32 {
			mu.Lock()
			defer mu.Unlock()
			if calls++; calls == 2 {
				return m&^0o7777 | 0o640
			}
			return m
		}
		_, err := chmodRuled(t, second, 0, nil, 0o600)
		wantCode(t, err, fault.ModeMismatch)
	})
	t.Run("staging", func(t *testing.T) {
		group := func(m uint32) uint32 { return m | 0o040 }
		b, root := newRuled(t, Options{}, statRules{fstat: group})
		_, err := b.Write(ctx(t), root+"/new.txt", strings.NewReader(""), files.WriteOptions{Exclusive: true, MaxBytes: 1, Private: true})
		wantCode(t, err, fault.OperationFailed)
		if _, err := os.Lstat(root + "/new.txt"); !os.IsNotExist(err) {
			t.Fatalf("published: %v", err)
		}
	})
	t.Run("read-only leftover", func(t *testing.T) {
		b, root := newRuled(t, Options{}, statRules{deny: windowsDeny})
		p := root + "/ro.txt"
		put(t, p, []byte("old"), 0o400)
		_, err := b.Write(ctx(t), p, bytes.NewReader([]byte("new")), files.WriteOptions{Size: 3})
		wantCode(t, err, fault.FilePermissionDenied)
		entries, _ := os.ReadDir(root)
		for _, e := range entries {
			if isStaging(e.Name()) {
				if got := perm(t, root+"/"+e.Name()); got != 0o400 {
					t.Fatalf("leftover %s made %o", e.Name(), got)
				}
				return
			}
		}
		t.Fatal("no leftover: the remove was not refused")
	})
}

// keepMetadata accepts LSTAT on the staging file only when it shows the
// bits of the original after the change.
func TestKeepMetadataUsesLstat(t *testing.T) {
	for _, editor := range []bool{false, true} {
		t.Run(map[bool]string{false: "upload", true: "editor"}[editor], func(t *testing.T) {
			var mu sync.Mutex
			chmods := 0
			b, root := newRuled(t, Options{}, statRules{fstat: windowsFstat,
				lstat: func(p string, a *statAnswer) {
					mu.Lock()
					defer mu.Unlock()
					if isStaging(p) && a.mode&0o777 == 0o640 {
						chmods++
						a.mode = a.mode&^0o777 | 0o600
					}
				}})
			p := root + "/f.txt"
			put(t, p, []byte("old"), 0o640)
			o := files.WriteOptions{Size: 3}
			want := fault.AtomicReplaceUnavailable
			if editor {
				o.ExpectedRevision = files.Revision([]byte("old"))
				want = fault.EditMetadataUnsupported
			}
			_, err := b.Write(ctx(t), p, strings.NewReader("new"), o)
			wantCode(t, err, want)
			if got, _ := os.ReadFile(p); string(got) != "old" || perm(t, p) != 0o640 {
				t.Fatalf("target %q %o", got, perm(t, p))
			}
			mu.Lock()
			defer mu.Unlock()
			if chmods == 0 {
				t.Fatal("the check after the change did not ask LSTAT")
			}
		})
	}
}

// windowsLstat is LSTAT of Win32-OpenSSH: 0600, or 0400 for a read-only
// file.
func windowsLstat(_ string, a *statAnswer) {
	if a.mode&modeType != modeRegular {
		return
	}
	if a.mode&0o200 == 0 {
		a.mode = a.mode&^0o7777 | 0o400
	} else {
		a.mode = a.mode&^0o7777 | 0o600
	}
}

// An FSTAT of 0444 after chmod 0444 is the read-only form Win32-OpenSSH
// always reports, not the requested bits: LSTAT shows 0400 and the
// change is refused instead of reported as done.
func TestChmodToHiddenFormChecksLstat(t *testing.T) {
	b, root := newRuled(t, Options{ChmodEnabled: true}, statRules{fstat: windowsFstat, lstat: windowsLstat})
	p := root + "/f"
	put(t, p, []byte("x"), 0o600)
	wantCode(t, b.Chmod(ctx(t), p, 0o444), fault.ModeMismatch)
	wantCode(t, b.Chmod(ctx(t), p, 0o666), fault.ModeMismatch)
	if err := b.Chmod(ctx(t), p, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := b.Chmod(ctx(t), p, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A replacement of a 0444 file: FSTAT 0444 on the staging file is the
// read-only form, not proof of the bits, so LSTAT must show 0444 too.
func TestKeepMetadataHiddenFormChecksLstat(t *testing.T) {
	b, root := newRuled(t, Options{}, statRules{fstat: windowsFstat, lstat: func(p string, a *statAnswer) {
		if isStaging(p) && a.mode&0o777 == 0o444 {
			a.mode = a.mode&^0o777 | 0o400
		}
	}})
	p := root + "/ro.txt"
	put(t, p, []byte("old"), 0o444)
	_, err := b.Write(ctx(t), p, strings.NewReader("new"), files.WriteOptions{Size: 3})
	wantCode(t, err, fault.AtomicReplaceUnavailable)
	if got, _ := os.ReadFile(p); string(got) != "old" {
		t.Fatalf("target %q", got)
	}
}

// The admin switch applies to an open source: turning it on offers
// permission changes without reopening, turning it off refuses them and
// says why.
func TestChmodFollowsTheSwitchOfAnOpenSource(t *testing.T) {
	var on atomic.Bool
	b, root := newRuled(t, Options{ChmodSwitch: on.Load}, statRules{})
	p := root + "/f"
	put(t, p, []byte("x"), 0o640)
	if c := b.Capabilities(); c.Ops.Has(files.CapChmod) || !c.ChmodOff {
		t.Fatalf("switch off: %+v", c)
	}
	wantCode(t, b.Chmod(ctx(t), p, 0o600), fault.UnsupportedOperation)
	on.Store(true)
	if c := b.Capabilities(); !c.Ops.Has(files.CapChmod) || c.ChmodOff {
		t.Fatalf("switch on: %+v", c)
	}
	if err := b.Chmod(ctx(t), p, 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	on.Store(false)
	wantCode(t, b.Chmod(ctx(t), p, 0o644), fault.UnsupportedOperation)
}
