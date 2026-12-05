package local

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/files"
)

// listing is an open directory read.
type listing struct {
	b    *Backend
	dir  *os.File
	path string
	root bool // dir is the root of the source

	mu     sync.Mutex
	done   bool // closed
	broken bool // a read timed out and may still run
}

// OpenListing implements files.Backend.
func (b *Backend) OpenListing(ctx context.Context, p string) (files.Listing, error) {
	d, err := b.dir(ctx, p)
	if err != nil {
		return nil, err
	}
	root, err := b.atRoot(ctx, d)
	if err != nil {
		b.closeFile(d)
		return nil, err
	}
	l := &listing{b: b, dir: d, path: p, root: root}
	if !b.track(l) {
		b.closeFile(d)
		return nil, errClosed
	}
	return l, nil
}

// Next implements files.Listing. Each name is described with fstatat on
// the open directory, without following links.
func (l *listing) Next(ctx context.Context, n int) ([]files.Entry, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done || l.broken || l.b.isClosed() {
		return nil, false, errClosed
	}
	n = min(max(n, 1), 4096)
	names, err := call(ctx, l.b.src.lim, func() ([]string, error) { return l.dir.Readdirnames(n) }, nil)
	more := true
	if errors.Is(err, io.EOF) {
		err, more = nil, false
	}
	if err != nil {
		// A read that timed out may still run on the directory: the
		// listing ends here.
		l.broken = true
		return nil, false, mapErr(err)
	}
	if len(names) < n {
		more = false
	}
	out := make([]files.Entry, 0, len(names))
	for _, raw := range names {
		if l.b.hidden(l.root, raw) {
			continue
		}
		st, err := l.b.lstatAt(ctx, l.dir, raw)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue // removed since the directory was read
			}
			return nil, false, mapErr(err)
		}
		name := files.EscapeRaw(raw)
		out = append(out, entryOf(path.Join(l.path, name), name, &st))
	}
	return out, more, nil
}

// Close implements files.Listing.
func (l *listing) Close() error {
	l.mu.Lock()
	if l.done {
		l.mu.Unlock()
		return nil
	}
	l.done = true
	l.mu.Unlock()
	l.b.untrack(l)
	l.b.closeFile(l.dir)
	return nil
}
