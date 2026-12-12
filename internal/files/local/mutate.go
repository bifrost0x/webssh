package local

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// Mkdir implements files.Backend. A configured dir_mode is applied
// exactly; otherwise the umask decides.
func (b *Backend) Mkdir(ctx context.Context, p string) error {
	if err := b.writable(ctx, p); err != nil {
		return err
	}
	dirPath, name, err := leaf(p)
	if err != nil {
		return err
	}
	if err := reservedName(name); err != nil {
		return err
	}
	d, err := b.dir(ctx, dirPath)
	if err != nil {
		return err
	}
	defer b.closeFile(d)
	if err := b.markerAt(ctx, d, name); err != nil {
		return err
	}
	mode := b.src.Def.DirMode.Perm()
	return mapMutationErr(do(ctx, b.src.lim, func() error {
		if mode == 0 {
			return unix.Mkdirat(fd(d), name, 0o777)
		}
		if err := unix.Mkdirat(fd(d), name, 0o700); err != nil {
			return err
		}
		n, err := unix.Openat(fd(d), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(n)
		return unix.Fchmod(n, uint32(mode))
	}))
}

// Rename implements files.Backend. It never replaces: renameat2 with
// RENAME_NOREPLACE, or on a file system without it a safe equivalent
// (renameNoReplace).
func (b *Backend) Rename(ctx context.Context, from, to string) error {
	if err := b.writable(ctx, from, to); err != nil {
		return err
	}
	fromDir, fromName, err := leaf(from)
	if err != nil {
		return err
	}
	toDir, toName, err := leaf(to)
	if err != nil {
		return err
	}
	if err := reservedName(toName); err != nil {
		return err
	}
	src, err := b.dir(ctx, fromDir)
	if err != nil {
		return err
	}
	defer b.closeFile(src)
	dst, err := b.dir(ctx, toDir)
	if err != nil {
		return err
	}
	defer b.closeFile(dst)
	if err := b.markerAt(ctx, src, fromName); err != nil {
		return err
	}
	if err := b.markerAt(ctx, dst, toName); err != nil {
		return err
	}
	return mapMutationErr(b.rechecked(ctx, func() error {
		return b.mutateAt(ctx, src, fromName, func(st *unix.Stat_t) error {
			if isType(st, unix.S_IFDIR) {
				if err := b.intoChecked(fd(dst)); err != nil {
					return err
				}
			}
			return renameNoReplace(src, fromName, dst, toName)
		})
	}))
}

// Remove implements files.Backend. A recursive remove first walks the
// tree within the budget, so a tree beyond it is refused before anything
// is deleted, then deletes it on open directories without following
// links.
func (b *Backend) Remove(ctx context.Context, p string, recursive bool, bud files.Budget) error {
	if err := b.writable(ctx, p); err != nil {
		return err
	}
	dirPath, name, err := leaf(p)
	if err != nil {
		return err
	}
	d, err := b.dir(ctx, dirPath)
	if err != nil {
		return err
	}
	defer b.closeFile(d)
	if err := b.markerAt(ctx, d, name); err != nil {
		return err
	}
	// A file or an empty folder is removed in the call that checks it; a
	// tree is checked there and removed below, on directories opened and
	// compared with st.
	var st unix.Stat_t
	err = mapMutationErr(b.rechecked(ctx, func() error {
		return b.mutateAt(ctx, d, name, func(now *unix.Stat_t) error {
			st = *now
			switch {
			case !isType(now, unix.S_IFDIR):
				return unix.Unlinkat(fd(d), name, 0)
			case !recursive:
				return unix.Unlinkat(fd(d), name, unix.AT_REMOVEDIR)
			}
			return nil
		})
	}))
	if err != nil || !recursive || !isType(&st, unix.S_IFDIR) {
		return err
	}
	if err := b.Walk(ctx, p, bud, func(files.Entry) error { return nil }); err != nil {
		return err
	}
	return b.removeTree(ctx, d, name, &st, 0)
}

// removeTree deletes the directory name in parent and everything below
// it. Each directory is opened with O_NOFOLLOW and checked to be the
// object described before, so a directory swapped for a link is never
// entered: the link itself is deleted.
func (b *Backend) removeTree(ctx context.Context, parent *os.File, name string, want *unix.Stat_t, depth int) error {
	if depth > files.DefaultMaxDepth*4 {
		return fault.New(fault.LimitExceeded, msgDepthLimit)
	}
	dir, err := b.openDirAt(ctx, parent, name, want)
	if err != nil {
		return err
	}
	defer b.closeFile(dir)
	for {
		names, err := call(ctx, b.src.lim, func() ([]string, error) { return dir.Readdirnames(512) }, nil)
		if err != nil && !errors.Is(err, io.EOF) {
			return mapErr(err)
		}
		if len(names) == 0 {
			break
		}
		for _, n := range names {
			st, err := b.lstatAt(ctx, dir, n)
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if err != nil {
				return mapErr(err)
			}
			if isType(&st, unix.S_IFDIR) {
				if err := b.removeTree(ctx, dir, n, &st, depth+1); err != nil {
					return err
				}
				continue
			}
			if err := do(ctx, b.src.lim, func() error { return unix.Unlinkat(fd(dir), n, 0) }); err != nil && !errors.Is(err, unix.ENOENT) {
				return mapMutationErr(err)
			}
		}
		// Entries were removed: read the directory again from the start.
		if _, err := dir.Seek(0, 0); err != nil {
			return mapErr(err)
		}
	}
	return mapMutationErr(do(ctx, b.src.lim, func() error { return unix.Unlinkat(fd(parent), name, unix.AT_REMOVEDIR) }))
}

// openDirAt opens the directory name in parent without following a link
// and checks that it is the object want describes.
func (b *Backend) openDirAt(ctx context.Context, parent *os.File, name string, want *unix.Stat_t) (*os.File, error) {
	f, err := call(ctx, b.src.lim, func() (*os.File, error) {
		n, err := unix.Openat(fd(parent), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(n, &st); err != nil || !sameObject(&st, want) {
			_ = unix.Close(n)
			if err != nil {
				return nil, err
			}
			return nil, errChanged
		}
		// One level below a directory already checked: only this one is
		// new on the way from the root.
		if b.set.inside[identOf(&st)] {
			_ = unix.Close(n)
			return nil, errProtected
		}
		if marked, err := b.set.marked(n); err != nil || marked {
			_ = unix.Close(n)
			if err != nil {
				return nil, err
			}
			return nil, errProtected
		}
		return os.NewFile(uintptr(n), name), nil // #nosec G115 -- a descriptor from openat is not negative
	}, func(f *os.File) { _ = f.Close() })
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, errChanged
		}
		return nil, mapErr(err)
	}
	return f, nil
}

// Chmod implements files.Backend.
func (b *Backend) Chmod(ctx context.Context, p string, perm fs.FileMode) error {
	return b.chmod(ctx, p, perm, nil)
}

// ChmodExpect changes the bits only if path is still the object the
// caller inspected (the permission jobs of internal/automation).
func (b *Backend) ChmodExpect(ctx context.Context, p string, perm fs.FileMode, want files.Entry) error {
	return b.chmod(ctx, p, perm, &want)
}

// chmod sets the nine permission bits of a regular file or a directory
// on a descriptor opened without following links (fchmod), never on a
// path: a link swapped in is never changed through. Set-user-ID,
// set-group-ID and sticky bits are never set.
func (b *Backend) chmod(ctx context.Context, p string, perm fs.FileMode, want *files.Entry) error {
	if err := b.writable(ctx); err != nil {
		return err
	}
	if !b.Capabilities().Ops.Has(files.CapChmod) || perm&^fs.ModePerm != 0 {
		return fault.New(fault.UnsupportedOperation, "")
	}
	dirPath, name, err := leaf(p)
	if err != nil {
		return err
	}
	if err := reservedName(name); err != nil {
		return err
	}
	d, err := b.dir(ctx, dirPath)
	if err != nil {
		return err
	}
	defer b.closeFile(d)
	if err := b.markerAt(ctx, d, name); err != nil {
		return err
	}
	before, err := b.lstatAt(ctx, d, name)
	if err != nil {
		return mapErr(err)
	}
	switch {
	case isType(&before, unix.S_IFLNK):
		return fault.New(fault.UnsupportedOperation, "")
	case !isType(&before, unix.S_IFREG) && !isType(&before, unix.S_IFDIR):
		return errSpecialFile
	}
	if want != nil && !matches(&before, want) {
		return fault.New(fault.MetadataChanged, "")
	}
	return mapMutationErr(b.rechecked(ctx, func() error {
		return b.mutateAt(ctx, d, name, func(now *unix.Stat_t) error { return setMode(d, name, now, &before, perm) })
	}))
}

// setMode changes the bits of name in d, described as now by mutateAt
// and as before by the caller, on a descriptor of exactly that object.
func setMode(d *os.File, name string, now, before *unix.Stat_t, perm fs.FileMode) error {
	if !sameObject(now, before) || now.Mode&unix.S_IFMT != before.Mode&unix.S_IFMT {
		return errChanged
	}
	n, viaPath, err := openForChmod(fd(d), name)
	if err != nil {
		return err
	}
	defer unix.Close(n)
	var st unix.Stat_t
	if err := unix.Fstat(n, &st); err != nil {
		return err
	}
	if !sameObject(&st, before) || st.Mode&unix.S_IFMT != before.Mode&unix.S_IFMT {
		return errChanged
	}
	if err := fchmod(n, viaPath, uint32(perm)); err != nil {
		return err
	}
	if err := unix.Fstat(n, &st); err != nil {
		return err
	}
	if st.Mode&0o7777 != uint32(perm) {
		return fault.New(fault.ModeMismatch, "")
	}
	return nil
}

// matches compares an object with what the caller saw.
func matches(st *unix.Stat_t, e *files.Entry) bool {
	if st.Mode != e.Mode || st.Size != e.Size {
		return false
	}
	if e.Owner != nil && (e.Owner.UID != st.Uid || e.Owner.GID != st.Gid) {
		return false
	}
	sec, _ := st.Mtim.Unix()
	return e.ModTime.IsZero() || sec == e.ModTime.Unix()
}

// openForChmod opens name in dir without following a link, for reading
// where it can. The owner may change the bits of an object it cannot
// read (a file set to 0000): then it is opened with O_PATH, which needs
// no access to the object itself.
func openForChmod(dir int, name string) (n int, viaPath bool, err error) {
	n, err = unix.Openat(dir, name, unix.O_RDONLY|openFlags, 0)
	if !errors.Is(err, unix.EACCES) {
		return n, false, err
	}
	n, err = unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	return n, true, err
}

// fchmod changes the bits of the object open as n. A descriptor opened
// with O_PATH cannot be passed to fchmod; its entry in /proc/self/fd
// refers to exactly the open object, whatever its path is now.
func fchmod(n int, viaPath bool, mode uint32) error {
	if !viaPath {
		return unix.Fchmod(n, mode)
	}
	return unix.Fchmodat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(n), mode, 0)
}
