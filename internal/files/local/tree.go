package local

import (
	"context"
	"errors"
	"io"
	"os"
	"path"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// walk is the state of one Walk.
type walk struct {
	b      *Backend
	bud    files.Budget
	fn     func(files.Entry) error
	visits int
	bytes  int64
}

func (w *walk) visit(e files.Entry, depth int) error {
	w.visits++
	if !e.IsDir {
		w.bytes += e.Size
	}
	switch {
	case w.visits > w.bud.MaxMembers:
		return fault.New(fault.LimitExceeded, msgMemberLimit)
	case depth > w.bud.MaxDepth:
		return fault.New(fault.LimitExceeded, msgDepthLimit)
	case w.bud.MaxBytes > 0 && w.bytes > w.bud.MaxBytes:
		return fault.New(fault.LimitExceeded, "")
	}
	return w.fn(e)
}

// Walk implements files.Backend: parents before children, directory
// order, links reported and never entered. Each directory is entered on
// a descriptor opened without following links and checked to be the
// directory just described.
func (b *Backend) Walk(ctx context.Context, p string, bud files.Budget, fn func(files.Entry) error) error {
	w := &walk{b: b, bud: bud.WithDefaults(), fn: fn}
	if p == "/" {
		d, err := b.dir(ctx, p)
		if err != nil {
			return err
		}
		defer b.closeFile(d)
		st, err := b.fstat(ctx, d)
		if err != nil {
			return mapErr(err)
		}
		if err := w.visit(entryOf("/", "/", &st), 0); err != nil {
			return err
		}
		return w.children(ctx, d, "/", 1)
	}
	dirPath, name, err := leaf(p)
	if err != nil {
		return err
	}
	parent, err := b.dir(ctx, dirPath)
	if err != nil {
		return err
	}
	defer b.closeFile(parent)
	st, err := b.lstatAt(ctx, parent, name)
	if err != nil {
		return mapErr(err)
	}
	return w.enter(ctx, parent, name, p, &st, 0)
}

// enter visits one object and, for a directory, everything below it.
func (w *walk) enter(ctx context.Context, parent *os.File, name, p string, st *unix.Stat_t, depth int) error {
	if err := w.visit(entryOf(p, path.Base(p), st), depth); err != nil {
		return err
	}
	if !isType(st, unix.S_IFDIR) {
		return nil
	}
	d, err := w.b.openDirAt(ctx, parent, name, st)
	if err != nil {
		return err
	}
	defer w.b.closeFile(d)
	return w.children(ctx, d, p, depth+1)
}

func (w *walk) children(ctx context.Context, d *os.File, p string, depth int) error {
	root, err := w.b.atRoot(ctx, d)
	if err != nil {
		return err
	}
	for {
		names, err := call(ctx, w.b.src.lim, func() ([]string, error) { return d.Readdirnames(512) }, nil)
		if err != nil && !errors.Is(err, io.EOF) {
			return mapErr(err)
		}
		for _, raw := range names {
			if w.b.hidden(root, raw) {
				continue
			}
			st, err := w.b.lstatAt(ctx, d, raw)
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if err != nil {
				return mapErr(err)
			}
			if err := w.enter(ctx, d, raw, path.Join(p, files.EscapeRaw(raw)), &st, depth); err != nil {
				return err
			}
		}
		if err != nil || len(names) == 0 {
			return nil
		}
	}
}
