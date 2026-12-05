package local

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// openFlags open the last element of a path: never through a link, never
// waiting for a FIFO writer, never becoming a controlling terminal.
const openFlags = unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC

// openRegular opens name in dir for reading. The object is described
// first and only a regular file is opened; the open descriptor is
// described again, so an object swapped in between (a FIFO, a device, a
// link) is closed without being read.
func (b *Backend) openRegular(ctx context.Context, dir *os.File, name string) (*os.File, unix.Stat_t, error) {
	before, err := b.lstatAt(ctx, dir, name)
	if err != nil {
		return nil, before, mapErr(err)
	}
	switch {
	case isType(&before, unix.S_IFDIR), isType(&before, unix.S_IFLNK):
		return nil, before, fault.New(fault.UnsupportedOperation, "")
	case !isType(&before, unix.S_IFREG):
		return nil, before, errSpecialFile
	}
	f, err := call(ctx, b.src.lim, func() (*os.File, error) {
		n, err := unix.Openat(fd(dir), name, unix.O_RDONLY|openFlags, 0)
		if err != nil {
			return nil, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(n, &st); err != nil || !isType(&st, unix.S_IFREG) || !sameObject(&st, &before) {
			_ = unix.Close(n)
			if err != nil {
				return nil, err
			}
			return nil, errChanged
		}
		if err := unix.SetNonblock(n, false); err != nil {
			_ = unix.Close(n)
			return nil, err
		}
		return os.NewFile(uintptr(n), name), nil // #nosec G115 -- a descriptor from openat is not negative
	}, func(f *os.File) { _ = f.Close() })
	if err != nil {
		return nil, before, mapErr(err)
	}
	return f, before, nil
}

var errChanged = fault.New(fault.SourceChanged, "")

// Open implements files.Backend.
func (b *Backend) Open(ctx context.Context, p string, r files.Range) (files.Reader, error) {
	dirPath, name, err := leaf(p)
	if err != nil {
		return nil, err
	}
	d, err := b.dir(ctx, dirPath)
	if err != nil {
		return nil, err
	}
	defer b.closeFile(d)
	f, st, err := b.openRegular(ctx, d, name)
	if err != nil {
		return nil, err
	}
	if r.Offset > 0 {
		if _, err := f.Seek(r.Offset, io.SeekStart); err != nil {
			b.closeFile(f)
			return nil, mapErr(err)
		}
	}
	rd := &reader{b: b, ctx: ctx, f: f, entry: entryOf(p, path.Base(p), &st), left: r.Length}
	if !b.track(rd) {
		b.closeFile(f)
		return nil, errClosed
	}
	return rd, nil
}

// reader reads a regular file through the limiter.
type reader struct {
	b     *Backend
	ctx   context.Context
	f     *os.File
	entry files.Entry
	left  int64 // below zero: to the end
	buf   []byte

	mu     sync.Mutex
	closed bool
	broken bool
}

func (r *reader) Entry() files.Entry { return r.entry }

func (r *reader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.broken || r.b.isClosed() {
		return 0, errClosed
	}
	if r.left == 0 {
		return 0, io.EOF
	}
	if r.left > 0 && int64(len(p)) > r.left {
		p = p[:r.left]
	}
	// The read fills a buffer of its own, so a read that outlives a
	// timeout never writes into p after Read returned; after a timeout
	// the reader is broken and the buffer never used again.
	if cap(r.buf) < len(p) {
		r.buf = make([]byte, len(p))
	}
	buf := r.buf[:len(p)]
	n, err := call(r.ctx, r.b.src.lim, func() (int, error) { return r.f.Read(buf) }, nil)
	copy(p, buf[:n])
	if r.left > 0 {
		r.left -= int64(n)
	}
	switch {
	case errors.Is(err, io.EOF):
		return n, io.EOF
	case err != nil:
		if _, ok := fault.From(err); ok {
			r.broken = true
		}
		return n, mapErr(err)
	}
	return n, nil
}

func (r *reader) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.mu.Unlock()
	r.b.untrack(r)
	r.b.closeFile(r.f)
	return nil
}
