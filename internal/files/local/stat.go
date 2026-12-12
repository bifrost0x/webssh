package local

import (
	"context"
	"path"
	"time"

	"github.com/bifrost0x/webssh/internal/files"
	"golang.org/x/sys/unix"
)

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
