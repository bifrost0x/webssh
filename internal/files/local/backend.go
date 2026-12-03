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
	"io/fs"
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

	mu     sync.Mutex
	closed bool
	open   map[io.Closer]struct{} // listings and readers, closed with the source
}

var _ files.Backend = (*Backend)(nil)

func newBackend(s *Source, o opened) *Backend {
	caps := files.Capabilities{Ops: files.CapList | files.CapRead | files.CapPreview | files.CapRecursive | files.CapRemoteTransfer}
	if !s.Def.ReadOnly {
		caps = files.Capabilities{Ops: files.CapAll | files.CapChmod, Replace: []files.Strategy{files.StrategyAtomic},
			RootWritable: true}
	}
	return &Backend{src: s, root: o.root, set: o.set, rootID: o.id, caps: caps, open: map[io.Closer]struct{}{}}
}

// Capabilities implements files.Backend. A read-only source offers
// listing, reading and copying out; every mutating method also refuses
// on its own.
func (b *Backend) Capabilities() files.Capabilities { return b.caps }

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

func (b *Backend) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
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

// writable refuses a mutation of a read-only source and of the marker.
func (b *Backend) writable(paths ...string) error {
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
	return nil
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
	if err != nil {
		return nil // nothing there yet: it cannot be the marker
	}
	m, err := b.lstatAt(ctx, d, marker)
	if err == nil && sameObject(&st, &m) {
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

// closeFile closes f within the limiter: closing a file on a network
// mount can block too.
func (b *Backend) closeFile(f *os.File) {
	_ = do(context.Background(), b.src.lim, f.Close)
}

// lstatAt describes name in the directory dir without following a link.
func (b *Backend) lstatAt(ctx context.Context, dir *os.File, name string) (unix.Stat_t, error) {
	return call(ctx, b.src.lim, func() (unix.Stat_t, error) {
		var st unix.Stat_t
		err := unix.Fstatat(fd(dir), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		return st, err
	}, nil)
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
		d, err := b.dir(ctx, path.Dir(p))
		if err != nil {
			return files.Entry{}, err
		}
		b.closeFile(d)
		info, err := call(ctx, b.src.lim, func() (fs.FileInfo, error) { return b.root.Stat(rel(p)) }, nil)
		if err != nil {
			return files.Entry{}, mapErr(err)
		}
		return entryOfInfo(p, info), nil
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

// entryOfInfo describes the target of a followed link. The owner is not
// reported: only the page's own Lstat needs it.
func entryOfInfo(p string, info fs.FileInfo) files.Entry {
	m := info.Mode()
	return files.Entry{
		Name: path.Base(p), Path: p, Size: info.Size(), Mode: posixMode(m), IsDir: m.IsDir(),
		IsSymlink: m&fs.ModeSymlink != 0, ModTime: info.ModTime().UTC(),
	}
}

// posixMode converts an fs.FileMode into st_mode bits.
func posixMode(m fs.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= unix.S_ISUID
	}
	if m&fs.ModeSetgid != 0 {
		v |= unix.S_ISGID
	}
	if m&fs.ModeSticky != 0 {
		v |= unix.S_ISVTX
	}
	switch {
	case m.IsDir():
		v |= unix.S_IFDIR
	case m&fs.ModeSymlink != 0:
		v |= unix.S_IFLNK
	case m&fs.ModeNamedPipe != 0:
		v |= unix.S_IFIFO
	case m&fs.ModeSocket != 0:
		v |= unix.S_IFSOCK
	case m&fs.ModeCharDevice != 0:
		v |= unix.S_IFCHR
	case m&fs.ModeDevice != 0:
		v |= unix.S_IFBLK
	default:
		v |= unix.S_IFREG
	}
	return v
}

// sameObject reports whether two stats describe the same object.
func sameObject(a, b *unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }

func isType(st *unix.Stat_t, t uint32) bool { return st.Mode&unix.S_IFMT == t }
