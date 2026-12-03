package local

import (
	"context"
	"io/fs"
	"path"
	"strings"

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
// (internal/transfer pins).
func (b *Backend) resolve(ctx context.Context, p string) (string, error) {
	if b.isClosed() {
		return "", errClosed
	}
	return call(ctx, b.src.lim, func() (string, error) {
		pending := strings.Split(rel(p), "/")
		var done []string // resolved raw names, no link among them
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
