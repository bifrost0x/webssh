// Package local is the file backend of local directories: directories of
// the server's own file system that the administrator lists in
// LOCAL_SOURCES_FILE and shares with accounts or roles.
//
// Every access goes through an os.Root on the configured directory, so a
// path never leaves it, with ".." or with a link. The last element of a
// path is handled with *at system calls on the directory that holds it,
// without following links: a link is listed and can be renamed or
// deleted, but never read, written or changed through. FIFOs, devices
// and sockets are never opened. All calls run in the source's bounded
// limiter (limiter.go), so a hanging network mount cannot exhaust the
// process.
package local

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// Backend is one open local source of one browser session.
type Backend struct {
	src    *Source
	root   *os.Root
	set    *protectedSet // the protected directories, as the open found them
	rootID ident
	caps   files.Capabilities
	// chmodSwitch, when set, reads the admin switch sftp_chmod_enabled on
	// every use; off, the backend offers no permission changes.
	chmodSwitch func() bool

	lost     chan struct{} // closed when the path no longer leads to root (anchored)
	lostOnce sync.Once

	mu     sync.Mutex
	closed bool
	open   map[io.Closer]struct{} // listings and readers, closed with the source
}

var (
	_ files.Backend = (*Backend)(nil)
	_ files.Lineage = (*Backend)(nil)
)

func newBackend(s *Source, o opened) *Backend {
	caps := files.Capabilities{Ops: files.CapList | files.CapRead | files.CapPreview | files.CapRecursive | files.CapRemoteTransfer}
	if !s.Def.ReadOnly {
		caps = files.Capabilities{Ops: files.CapAll | files.CapChmod, Replace: []files.Strategy{files.StrategyAtomic},
			RootWritable: true}
	}
	return &Backend{src: s, root: o.root, set: o.set, rootID: o.id, caps: caps, open: map[io.Closer]struct{}{},
		lost: make(chan struct{})}
}

// withoutChmod takes permission changes away from a backend that is not
// shared yet: the admin switch sftp_chmod_enabled is off.
func (b *Backend) withoutChmod() {
	if b.caps.Ops.Has(files.CapChmod) {
		b.caps.Ops &^= files.CapChmod
		b.caps.ChmodOff = true
	}
}

// Capabilities implements files.Backend. A read-only source offers
// listing, reading and copying out; every mutating method also refuses
// on its own. Permission changes follow the admin switch as it is now.
func (b *Backend) Capabilities() files.Capabilities {
	c := b.caps
	if c.Ops.Has(files.CapChmod) && b.chmodSwitch != nil && !b.chmodSwitch() {
		c.Ops &^= files.CapChmod
		c.ChmodOff = true
	}
	return c
}

// Home implements files.Backend: the root of the directory.
func (b *Backend) Home(context.Context) (string, error) {
	if b.isClosed() {
		return "", errClosed
	}
	return "/", nil
}

// LoginUID is the account the files of the source are changed as: the
// WebSSH process. The permission jobs compare the owners of the folders
// on a path with it; the owner of the shared directory may be another
// account (root).
func (b *Backend) LoginUID(context.Context) (uint32, error) {
	return uint32(os.Geteuid()), nil // #nosec G115 -- a user id is not negative
}

// Close implements files.Backend.
func (b *Backend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	open := b.open
	b.open = nil
	b.mu.Unlock()
	for c := range open {
		_ = c.Close()
	}
	// The root's descriptor is closed by os.Root once the calls still
	// running on it return.
	return b.root.Close()
}

// isClosed reports a closed backend, and one whose source turned out to
// contain WebSSH's data after it was opened (a later scan): every
// operation stops at once.
func (b *Backend) isClosed() bool {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	return closed || b.src.blocked(b.rootID)
}

// track registers c to be closed with the source; false when the source
// is already closed.
func (b *Backend) track(c io.Closer) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.open[c] = struct{}{}
	return true
}

func (b *Backend) untrack(c io.Closer) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.open, c)
}

// writable refuses a mutation of a read-only source and of the marker,
// and of a source whose directory went away (anchored).
func (b *Backend) writable(ctx context.Context, paths ...string) error {
	if b.isClosed() {
		return errClosed
	}
	if b.src.Def.ReadOnly {
		return errReadOnly
	}
	for _, p := range paths {
		if b.src.Def.Marker != "" && p == "/"+b.src.Def.Marker {
			return errMarker
		}
	}
	return b.anchored(ctx)
}

// atRoot reports whether the open directory d is the root of the source,
// whatever path reached it (a link such as "self -> ." included).
func (b *Backend) atRoot(ctx context.Context, d *os.File) (bool, error) {
	st, err := b.fstat(ctx, d)
	if err != nil {
		return false, mapErr(err)
	}
	return identOf(&st) == b.rootID, nil
}

// markerAt refuses a change of the marker file: the marker name in the
// root, reached by any path, and any other name in the root that is the
// marker file (a case-insensitive share answers ".WEBSSH-SOURCE" with it).
func (b *Backend) markerAt(ctx context.Context, d *os.File, name string) error {
	marker := b.src.Def.Marker
	if marker == "" {
		return nil
	}
	root, err := b.atRoot(ctx, d)
	if err != nil || !root {
		return err
	}
	if name == marker {
		return errMarker
	}
	st, err := b.lstatAt(ctx, d, name)
	if errors.Is(err, unix.ENOENT) {
		return nil // nothing there yet: it cannot be the marker
	}
	if err != nil {
		return mapErr(err)
	}
	m, err := b.lstatAt(ctx, d, marker)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil
	case err != nil:
		return mapErr(err)
	case sameObject(&st, &m):
		return errMarker
	}
	return nil
}

// hidden reports the marker file in the root: it is never listed or
// walked, since nothing can be done with it through the source.
func (b *Backend) hidden(atRoot bool, raw string) bool {
	return atRoot && b.src.Def.Marker != "" && raw == b.src.Def.Marker
}

// rel turns a canonical path of the page into a name relative to the
// root, in the bytes the file system uses (files.UnescapeRaw).
func rel(p string) string {
	r := strings.TrimPrefix(files.UnescapeRaw(p), "/")
	if r == "" {
		return "."
	}
	return r
}

// leaf splits a canonical path into its directory and last element; the
// root has no leaf.
func leaf(p string) (dir, name string, err error) {
	if p == "/" || p == "" {
		return "", "", fault.New(fault.UnsupportedOperation, "")
	}
	name = files.UnescapeRaw(path.Base(p))
	if name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return "", "", fault.New(fault.InvalidRequest, "The path is invalid.")
	}
	return path.Dir(p), name, nil
}

// dir opens the directory p inside the root. Links in p are followed
// inside the root only (os.Root). os.Root crosses mount points, so the
// directory reached is compared with the protected directories, together
// with every directory between it and the root (protectedSet.confine).
func (b *Backend) dir(ctx context.Context, p string) (*os.File, error) {
	if b.isClosed() {
		return nil, errClosed
	}
	f, err := call(ctx, b.src.lim, func() (*os.File, error) {
		f, err := b.root.OpenFile(rel(p), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		if err := b.set.confine(fd(f), b.rootID); err != nil {
			_ = f.Close()
			if errors.Is(err, errMoved) {
				return nil, errChanged
			}
			return nil, err
		}
		return f, nil
	}, func(f *os.File) { _ = f.Close() })
	if err != nil {
		return nil, mapErr(err)
	}
	return f, nil
}

// Lineage implements files.Lineage.
func (b *Backend) Lineage(ctx context.Context, p string) ([]files.DirID, error) {
	d, err := b.dir(ctx, p)
	if err != nil {
		return nil, err
	}
	defer b.closeFile(d)
	ids, err := call(ctx, b.src.lim, func() ([]files.DirID, error) {
		var out []files.DirID
		err := walkUp(fd(d), func(_ int, id ident) bool {
			out = append(out, files.DirID{Dev: id.dev, Ino: id.ino})
			return false
		})
		return out, err
	}, nil)
	if err != nil {
		return nil, mapErr(err)
	}
	return ids, nil
}

// closeFile closes f within the limiter: closing a file on a network
// mount can block too.
func (b *Backend) closeFile(f *os.File) {
	cleanup(b.src.lim, f.Close)
}

// fstatat is unix.Fstatat; tests replace it to fail.
var fstatat = unix.Fstatat

// lstatAt describes name in the directory dir without following a link.
func (b *Backend) lstatAt(ctx context.Context, dir *os.File, name string) (unix.Stat_t, error) {
	return call(ctx, b.src.lim, func() (unix.Stat_t, error) {
		var st unix.Stat_t
		err := fstatat(fd(dir), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		return st, err
	}, nil)
}

// mutateAt runs change on the entry name in d in one limiter call, after
// describing it and checking it with guardAt: the check and the change
// see the same object, and an error of either ends the call. A call that
// outlives its caller still makes the change only after the check.
func (b *Backend) mutateAt(ctx context.Context, d *os.File, name string, change func(st *unix.Stat_t) error) error {
	return do(ctx, b.src.lim, func() error {
		var st unix.Stat_t
		if err := fstatat(fd(d), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if err := b.guardAt(fd(d), name, &st); err != nil {
			return err
		}
		return change(&st)
	})
}

// rechecked runs op, a change of a folder, and when the mount table
// changed since the last scan of the source (errMountsChanged), searches
// the source again and runs op once more.
func (b *Backend) rechecked(ctx context.Context, op func() error) error {
	err := op()
	if !mountsChanged(err) {
		return err
	}
	if _, err := b.src.screen(ctx, opened{root: b.root, set: b.set, id: b.rootID}); err != nil {
		if _, ok := fault.From(err); ok {
			return err
		}
		return fault.Wrap(fault.SourceUnavailable, err, "")
	}
	if err := op(); !mountsChanged(err) {
		return err
	}
	return errUnverified
}

// mountsChanged reports errMountsChanged itself; errors.Is matches every
// fault of its code.
func mountsChanged(err error) bool {
	e, ok := errors.AsType[*fault.Error](err)
	return ok && e == errMountsChanged
}

// fstat describes an open file or directory.
func (b *Backend) fstat(ctx context.Context, f *os.File) (unix.Stat_t, error) {
	return call(ctx, b.src.lim, func() (unix.Stat_t, error) {
		var st unix.Stat_t
		err := unix.Fstat(fd(f), &st)
		return st, err
	}, nil)
}

// fd is the descriptor of an open directory or file.
func fd(f *os.File) int { return int(f.Fd()) } // #nosec G115 -- a file descriptor fits in int

// Stat implements files.Backend.
func (b *Backend) Stat(ctx context.Context, p string, follow bool) (files.Entry, error) {
	if p == "/" {
		d, err := b.dir(ctx, p)
		if err != nil {
			return files.Entry{}, err
		}
		defer b.closeFile(d)
		st, err := b.fstat(ctx, d)
		if err != nil {
			return files.Entry{}, mapErr(err)
		}
		return entryOf("/", "/", &st), nil
	}
	if follow {
		// The target is described under its canonical path, as SFTP does
		// with REALPATH, so a caller sees when a folder became a link.
		target, err := b.resolve(ctx, p)
		if err != nil {
			return files.Entry{}, mapErr(err)
		}
		return b.Stat(ctx, target, false)
	}
	dirPath, name, err := leaf(p)
	if err != nil {
		return files.Entry{}, err
	}
	d, err := b.dir(ctx, dirPath)
	if err != nil {
		return files.Entry{}, err
	}
	defer b.closeFile(d)
	st, err := b.lstatAt(ctx, d, name)
	if err != nil {
		return files.Entry{}, mapErr(err)
	}
	return entryOf(p, path.Base(p), &st), nil
}

// entryOf describes an object from its stat; name is the page's form.
func entryOf(p, name string, st *unix.Stat_t) files.Entry {
	t := st.Mode & unix.S_IFMT
	return files.Entry{
		Name: name, Path: p, Size: st.Size, Mode: st.Mode, IsDir: t == unix.S_IFDIR, IsSymlink: t == unix.S_IFLNK,
		ModTime: time.Unix(st.Mtim.Unix()).UTC(), Owner: &files.Owner{UID: st.Uid, GID: st.Gid},
	}
}

// sameObject reports whether two stats describe the same object.
func sameObject(a, b *unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }

func isType(st *unix.Stat_t, t uint32) bool { return st.Mode&unix.S_IFMT == t }
