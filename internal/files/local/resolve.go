package local

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// maxLinks bounds the links followed while a path is resolved, as the
// kernel does (ELOOP).
const maxLinks = 40

var errLoop = fault.New(fault.UnsupportedOperation, "")

// resolve returns the canonical path p refers to inside the root, every
// link followed as os.Root follows it: relative to its directory, never
// above the root, never to an absolute target. The page and the copies
// compare this path to see that a folder was not swapped for a link
// (internal/transfer pins). Every directory a name is looked up in is
// confined first, as every other access is: a protected folder neither
// answers whether a name exists in it nor where a link in it points.
func (b *Backend) resolve(ctx context.Context, p string) (string, error) {
	if b.isClosed() {
		return "", errClosed
	}
	return call(ctx, b.src.lim, func() (string, error) {
		pending := strings.Split(rel(p), "/")
		var done []string // resolved raw names, no link among them
		checked := ""     // the directory confined last
		links := 0
		for len(pending) > 0 {
			name := pending[0]
			pending = pending[1:]
			switch name {
			case "", ".":
				continue
			case "..":
				if len(done) == 0 {
					return "", fault.New(fault.FileNotFound, "")
				}
				done = done[:len(done)-1]
				continue
			}
			if dir := path.Join(append([]string{"."}, done...)...); dir != checked {
				if err := b.confined(dir); err != nil {
					return "", err
				}
				checked = dir
			}
			cur := path.Join(append(append([]string{}, done...), name)...)
			info, err := b.root.Lstat(cur)
			if err != nil {
				return "", err
			}
			if info.Mode()&fs.ModeSymlink == 0 {
				done = append(done, name)
				continue
			}
			if links++; links > maxLinks {
				return "", errLoop
			}
			target, err := b.root.Readlink(cur)
			if err != nil {
				return "", err
			}
			if path.IsAbs(target) {
				return "", fault.New(fault.FileNotFound, "")
			}
			pending = append(strings.Split(target, "/"), pending...)
		}
		out := make([]string, len(done))
		for i, n := range done {
			out[i] = files.EscapeRaw(n)
		}
		return "/" + strings.Join(out, "/"), nil
	}, nil)
}

// confined opens the directory dir, relative to the root and free of
// links, and checks it as dir does (protectedSet.confine). It runs
// inside a call of the limiter.
func (b *Backend) confined(dir string) error {
	f, err := b.root.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := b.set.confine(fd(f), b.rootID); err != nil {
		if errors.Is(err, errMoved) {
			return errChanged
		}
		return err
	}
	return nil
}
