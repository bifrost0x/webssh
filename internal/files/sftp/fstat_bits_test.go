package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pkgsftp "github.com/pkg/sftp"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// statRules changes the answers of pkg/sftp's server on the local file
// system the way another server answers.
type statRules struct {
	// fstat rewrites the mode of every FSTAT answer.
	fstat func(mode uint32) uint32
	// lstat rewrites an LSTAT answer for p.
	lstat func(p string, a *statAnswer)
	// deny answers a request with PERMISSION_DENIED instead of passing it
	// on; name is the extension name of an extended request.
	deny func(typ byte, name string, paths []string) bool
}

// windowsFstat is Win32-OpenSSH: FSTAT reports 0666, or 0444 for a
// read-only file, whatever the permission bits are.
func windowsFstat(mode uint32) uint32 {
	if mode&0o200 == 0 {
		return mode&^0o7777 | 0o444
	}
	return mode&^0o7777 | 0o666
}

// windowsDeny is Win32-OpenSSH on a read-only file: it cannot be removed,
// replaced by a rename or changed with lsetstat.
func windowsDeny(typ byte, name string, paths []string) bool {
	readOnly := func(p string) bool {
		fi, err := os.Lstat(p)
		return err == nil && fi.Mode().Perm()&0o200 == 0
	}
	switch {
	case typ == fxpRemove:
		return readOnly(paths[0])
	case typ == fxpExtended && name == extPosixRename:
		return readOnly(paths[1])
	case typ == fxpExtended && name == extLsetstat:
		return readOnly(paths[0])
	}
	return false
}

// newRuled is newLocal behind a proxy that applies r.
func newRuled(t *testing.T, o Options, r statRules) (*Backend, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, up := net.Pipe()
	down, cli := net.Pipe()
	server, err := pkgsftp.NewServer(srv, pkgsftp.WithServerWorkingDirectory(root))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = server.Serve(); close(done) }()
	p := &statProxy{rules: r, client: down, server: up, pending: map[uint32]pendingStat{}}
	go p.requests()
	go p.answers()
	c, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	b, err := Open(c, cli, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = b.Close()
		_ = down.Close()
		_ = up.Close()
		_ = srv.Close()
		<-done
	})
	return b, root
}

// statAnswer is the part of an ATTRS answer a rule may change.
type statAnswer struct {
	mode       uint32
	size       uint64
	uid, mtime uint32
}

type pendingStat struct {
	typ  byte
	path string
}

type statProxy struct {
	rules          statRules
	client, server net.Conn
	mu             sync.Mutex // pending and writes to client
	pending        map[uint32]pendingStat
}

func readPacket(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint32(head))
	_, err := io.ReadFull(r, body)
	return body, err
}

func frame(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func strings3(b []byte, n int) []string {
	var out []string
	for range n {
		if len(b) < 4 {
			break
		}
		l := binary.BigEndian.Uint32(b)
		if uint32(len(b)-4) < l {
			break
		}
		out = append(out, string(b[4:4+l]))
		b = b[4+l:]
	}
	return out
}

func (p *statProxy) requests() {
	for {
		body, err := readPacket(p.client)
		if err != nil {
			_ = p.server.Close()
			return
		}
		if body[0] != fxpInit && len(body) >= 5 {
			typ, id := body[0], binary.BigEndian.Uint32(body[1:5])
			args := strings3(body[5:], 3)
			name, paths := "", args
			if typ == fxpExtended && len(args) > 0 {
				name, paths = args[0], args[1:]
			}
			if p.rules.deny != nil && len(paths) > 0 && p.rules.deny(typ, name, paths) {
				p.mu.Lock()
				_, _ = p.client.Write(pkt(fxpStatus, id, statusBody(fxPermissionDenied)))
				p.mu.Unlock()
				continue
			}
			if typ == fxpFstat || typ == fxpLstat {
				st := pendingStat{typ: typ}
				if typ == fxpLstat && len(paths) > 0 {
					st.path = paths[0]
				}
				p.mu.Lock()
				p.pending[id] = st
				p.mu.Unlock()
			}
		}
		if body[0] == fxpExtended && len(body) >= 9 {
			// lsetstat@openssh.com, which pkg/sftp's server lacks, as
			// SETSTAT: the test files are never links.
			if n := binary.BigEndian.Uint32(body[5:]); 9+int(n) <= len(body) && string(body[9:9+n]) == extLsetstat {
				body = append(append([]byte{fxpSetstat}, body[1:5]...), body[9+n:]...)
			}
		}
		if _, err := p.server.Write(frame(body)); err != nil {
			return
		}
	}
}

func (p *statProxy) answers() {
	for {
		body, err := readPacket(p.server)
		if err != nil {
			_ = p.client.Close()
			return
		}
		if body[0] == fxpVersion {
			body = append(append(body, str([]byte(extLsetstat))...), str([]byte("1"))...)
		} else if len(body) >= 5 {
			id := binary.BigEndian.Uint32(body[1:5])
			p.mu.Lock()
			st, ok := p.pending[id]
			delete(p.pending, id)
			p.mu.Unlock()
			if ok && body[0] == fxpAttrs {
				p.rewrite(st, body[5:])
			}
		}
		p.mu.Lock()
		_, err = p.client.Write(frame(body))
		p.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// rewrite changes the attributes a in place.
func (p *statProxy) rewrite(st pendingStat, a []byte) {
	flags := binary.BigEndian.Uint32(a)
	const sizeAt, uidAt, modeAt, mtimeAt = 4, 12, 20, 28
	if flags&(attrSize|attrUIDGID|attrPermissions|attrACModTime) != attrSize|attrUIDGID|attrPermissions|attrACModTime {
		return
	}
	v := statAnswer{
		mode: binary.BigEndian.Uint32(a[modeAt:]), size: binary.BigEndian.Uint64(a[sizeAt:]),
		uid: binary.BigEndian.Uint32(a[uidAt:]), mtime: binary.BigEndian.Uint32(a[mtimeAt:]),
	}
	switch {
	case st.typ == fxpFstat && p.rules.fstat != nil:
		v.mode = p.rules.fstat(v.mode)
	case st.typ == fxpLstat && p.rules.lstat != nil:
		p.rules.lstat(st.path, &v)
	}
	binary.BigEndian.PutUint32(a[modeAt:], v.mode)
	binary.BigEndian.PutUint64(a[sizeAt:], v.size)
	binary.BigEndian.PutUint32(a[uidAt:], v.uid)
	binary.BigEndian.PutUint32(a[mtimeAt:], v.mtime)
}

func isStaging(p string) bool { return strings.HasPrefix(filepath.Base(p), ".webssh-") }

func perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// Win32-OpenSSH reports 0666 on FSTAT; LSTAT on the path reports the bits
// (#345). create_file, replacements, editor saves and chmod read them
// from LSTAT where FSTAT does not show them.
func TestFstatWithoutPermissionBits(t *testing.T) {
	windows := func(t *testing.T) (*Backend, string, context.Context) {
		b, root := newRuled(t, Options{ChmodEnabled: true}, statRules{fstat: windowsFstat})
		t.Cleanup(func() { noStaging(t, root) })
		return b, root, ctx(t)
	}
	t.Run("create_file", func(t *testing.T) {
		b, root, c := windows(t)
		p := root + "/new.txt"
		if _, err := b.Write(c, p, strings.NewReader(""), files.WriteOptions{Exclusive: true, MaxBytes: 1, Private: true}); err != nil {
			t.Fatal(err)
		}
		if got := perm(t, p); got != 0o600 {
			t.Fatalf("create_file mode %o", got)
		}
	})
	t.Run("replace", func(t *testing.T) {
		b, root, c := windows(t)
		up := root + "/up.bin"
		put(t, up, []byte("old"), 0o640)
		if _, err := b.Write(c, up, strings.NewReader("new"), files.WriteOptions{Size: 3}); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(up); string(got) != "new" || perm(t, up) != 0o640 {
			t.Fatalf("replacement %q %o", got, perm(t, up))
		}
	})
	t.Run("editor", func(t *testing.T) {
		b, root, c := windows(t)
		ed := root + "/edit.txt"
		put(t, ed, []byte("a\n"), 0o600)
		if _, err := b.Write(c, ed, strings.NewReader("b\n"), files.WriteOptions{Size: 2, ExpectedRevision: files.Revision([]byte("a\n"))}); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(ed); string(got) != "b\n" || perm(t, ed) != 0o600 {
			t.Fatalf("editor save %q %o", got, perm(t, ed))
		}
	})
	t.Run("chmod", func(t *testing.T) {
		b, root, c := windows(t)
		p := root + "/f"
		put(t, p, []byte("x"), 0o640)
		if err := b.Chmod(c, p, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := perm(t, p); got != 0o600 {
			t.Fatalf("chmod %o", got)
		}
		e, err := b.Stat(c, p, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.ChmodExpect(c, p, 0o644, e); err != nil {
			t.Fatal(err)
		}
		wantCode(t, b.ChmodExpect(c, p, 0o600, e), fault.MetadataChanged)
		if got := perm(t, p); got != 0o644 {
			t.Fatalf("stale chmod changed the mode to %o", got)
		}
	})
}

// A server whose FSTAT and LSTAT both show group or other bits on the
// staging file (OpenSSH for Unix with a forced create mode) is refused as
// before: the LSTAT check is as strict as the FSTAT check.
func TestStagingBitsStayStrict(t *testing.T) {
	open := func(mode uint32) uint32 { return mode&^0o777 | 0o666 }
	staging := func(p string, a *statAnswer) {
		if isStaging(p) {
			a.mode = open(a.mode)
		}
	}
	b, root := newRuled(t, Options{ChmodEnabled: true}, statRules{fstat: open, lstat: staging})
	c := ctx(t)
	_, err := b.Write(c, root+"/new.txt", strings.NewReader(""), files.WriteOptions{Exclusive: true, MaxBytes: 1, Private: true})
	wantCode(t, err, fault.OperationFailed)
	if _, err := os.Lstat(root + "/new.txt"); !os.IsNotExist(err) {
		t.Fatalf("create_file published a file: %v", err)
	}
	up := root + "/up.bin"
	put(t, up, []byte("old"), 0o600)
	_, err = b.Write(c, up, strings.NewReader("new"), files.WriteOptions{Size: 3})
	wantCode(t, err, fault.OperationFailed)
	_, err = b.Write(c, up, strings.NewReader("new"), files.WriteOptions{Size: 3, ExpectedRevision: files.Revision([]byte("old"))})
	wantCode(t, err, fault.OperationFailed)
	if got, _ := os.ReadFile(up); string(got) != "old" {
		t.Fatalf("target changed: %q", got)
	}
	noStaging(t, root)
}

// The LSTAT answer counts only when it describes the object behind the
// handle: a link, or a file of another size, under the staging name is
// refused.
func TestStagingLstatMustMatchTheHandle(t *testing.T) {
	cases := map[string]func(a *statAnswer){
		"link":        func(a *statAnswer) { a.mode = a.mode&^modeType | modeLink },
		"other size":  func(a *statAnswer) { a.size++ },
		"other mtime": func(a *statAnswer) { a.mtime++ },
		"other owner": func(a *statAnswer) { a.uid++ },
		"group bits":  func(a *statAnswer) { a.mode |= 0o040 },
		"special bit": func(a *statAnswer) { a.mode |= 0o4000 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			lstat := func(p string, a *statAnswer) {
				if isStaging(p) {
					change(a)
				}
			}
			b, root := newRuled(t, Options{}, statRules{fstat: windowsFstat, lstat: lstat})
			_, err := b.Write(ctx(t), root+"/new.txt", strings.NewReader(""), files.WriteOptions{Exclusive: true, MaxBytes: 1, Private: true})
			wantCode(t, err, fault.OperationFailed)
			if _, err := os.Lstat(root + "/new.txt"); !os.IsNotExist(err) {
				t.Fatalf("published: %v", err)
			}
		})
	}
}

// chmod through the handle accepts the LSTAT answer only when it shows
// exactly the inspected object: here the check after the open sees
// another size.
func TestChmodLstatMustMatch(t *testing.T) {
	var mu sync.Mutex
	seen := -1 // LSTATs of f since the inspection
	b, root := newRuled(t, Options{ChmodEnabled: true}, statRules{fstat: windowsFstat,
		lstat: func(p string, a *statAnswer) {
			mu.Lock()
			defer mu.Unlock()
			if filepath.Base(p) != "f" || seen < 0 {
				return
			}
			if seen++; seen > 1 {
				a.size++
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
	wantCode(t, b.ChmodExpect(ctx(t), p, 0o600, e), fault.MetadataChanged)
	if got := perm(t, p); got != 0o640 {
		t.Fatalf("mode changed to %o", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen != 2 {
		t.Fatalf("%d LSTATs, want the inspection check and the handle check", seen)
	}
}

// Win32-OpenSSH refuses to rename over a read-only file, and to delete or
// lsetstat the read-only staging file left by that: it is made writable
// through a handle and deleted.
func TestReadOnlyStagingIsRemoved(t *testing.T) {
	b, root := newRuled(t, Options{}, statRules{fstat: windowsFstat, deny: windowsDeny})
	p := root + "/ro.txt"
	put(t, p, []byte("old"), 0o400)
	_, err := b.Write(ctx(t), p, bytes.NewReader([]byte("new")), files.WriteOptions{Size: 3})
	wantCode(t, err, fault.FilePermissionDenied)
	if left := b.Leftovers(); len(left) != 0 {
		t.Fatalf("leftovers %v", left)
	}
	noStaging(t, root)
	if got, _ := os.ReadFile(p); string(got) != "old" || perm(t, p) != 0o400 {
		t.Fatalf("target %q %o", got, perm(t, p))
	}
}
