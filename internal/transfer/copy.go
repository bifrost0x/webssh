package transfer

import (
	"context"
	"io"
	"math"
	"path"
	"slices"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// budget bounds the bytes and members of one copy or archive
// (TransferBudget in app/remote_transfer.py).
type budget struct {
	maxBytes   int64
	maxMembers int
	maxDepth   int
	used       int64
}

var errLimit = fault.New(fault.LimitExceeded, "")

// overBudget is errLimit with the bytes the copy or archive would have
// needed, for the page's explanation of the limit.
type overBudget struct{ need int64 }

func (e *overBudget) Error() string { return errLimit.Error() }
func (e *overBudget) Unwrap() error { return errLimit }

// declare checks that n more bytes fit before they are read.
func (b *budget) declare(n int64) error {
	if n < 0 {
		return errLimit
	}
	if n > b.maxBytes-b.used {
		return &overBudget{need: addCapped(b.used, n)}
	}
	return nil
}

// addCapped is a+b for non-negative a and b, capped at math.MaxInt64: a
// server can declare any size, and an overflow must not pass the limit.
func addCapped(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

// tree walks dir within the budget and returns the entries below it
// (not dir itself), parents first. A link or a special file (pipe,
// socket, device) anywhere refuses the copy before anything is written,
// as do the depth limit and declared sizes beyond the byte limit.
func (b *budget) tree(ctx context.Context, src files.Backend, dir string) ([]files.Entry, error) {
	var out []files.Entry
	var declared int64
	// Walk counts dir itself as a member; Python's iter_tree did not.
	err := src.Walk(ctx, dir, files.Budget{MaxMembers: b.maxMembers + 1, MaxDepth: b.maxDepth}, func(e files.Entry) error {
		if e.Path == dir {
			return nil
		}
		if !strings.HasPrefix(e.Path, strings.TrimSuffix(dir, "/")+"/") {
			return errUnsafe
		}
		if e.IsSymlink {
			return &linkError{rel: strings.TrimPrefix(e.Path, strings.TrimSuffix(dir, "/")+"/")}
		}
		if special(e) {
			return &specialError{rel: strings.TrimPrefix(e.Path, strings.TrimSuffix(dir, "/")+"/")}
		}
		if !e.IsDir {
			if e.Size < 0 {
				return errLimit
			}
			declared = addCapped(declared, e.Size)
			if declared > b.maxBytes-b.used {
				return &overBudget{need: addCapped(b.used, declared)}
			}
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// linkError is errLink for a link found below the walked folder; rel is
// its path relative to that folder, never a path of the server.
type linkError struct{ rel string }

func (e *linkError) Error() string { return errLink.Error() + ": " + e.rel }
func (e *linkError) Unwrap() error { return errLink }

// special reports a pipe, socket or device. Only type bits the server
// states count: an SFTP server may send no permissions at all (mode 0),
// and such an entry is still read as a file.
func special(e files.Entry) bool {
	switch e.Mode & 0o170000 {
	case 0o010000, 0o020000, 0o060000, 0o140000:
		return !e.IsDir
	}
	return false
}

// specialError is errSpecial for a pipe, socket or device below the
// walked folder; rel is its path relative to that folder.
type specialError struct{ rel string }

func (e *specialError) Error() string { return errSpecial.Error() + ": " + e.rel }
func (e *specialError) Unwrap() error { return errSpecial }

var (
	errLink    = fault.New(fault.TransferUnavailable, "Reparse points are not supported")
	errSpecial = fault.New(fault.TransferUnavailable, "Only regular files and folders can be transferred")
	errUnsafe  = fault.New(fault.TransferUnavailable, "Unsafe recursive source path")
	errSame    = fault.New(fault.FileConflict, "Source and destination are identical")
	// errOverlap has the code of a refused move (files.Service.Rename);
	// its reason lets the page tell it from a malformed request.
	errOverlap = &fault.Error{
		Code: fault.InvalidRequest, Message: "A folder cannot be copied into itself or onto a folder that contains it",
		Details: map[string]any{"reason": ReasonOverlap},
	}
)

// nested reports whether a lies below b or b below a; equal paths are not
// nested (errSame).
func nested(a, b string, fold bool) bool {
	if fold {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	return a != b && (files.Within(a, b, false) || files.Within(b, a, false))
}

// copier copies one entry from src to dst (copy_remote_entry).
type copier struct {
	src, dst         files.Backend
	sameSource, fold bool
	// sameServer is set when both sources may reach one file system (one
	// endpoint under two source ids); the roots are compared canonically.
	sameServer bool
	replace    bool
	bud        *budget
	chunk      int
	// progress gets the path of the file, the bytes of the whole copy and
	// the declared size of the file.
	progress func(path string, total, size int64)
	members  int
}

// run copies from to to: a file, or a directory with everything below it.
func (c *copier) run(ctx context.Context, from, to string) error {
	if c.sameSource && (from == to || c.fold && strings.EqualFold(from, to)) {
		return errSame
	}
	st, err := c.src.Stat(ctx, from, false)
	if err != nil {
		return err
	}
	if st.IsSymlink {
		return errLink
	}
	if !st.IsDir {
		c.members = 1
		return c.file(ctx, from, to)
	}
	srcPin, err := pinRoot(ctx, c.src, from)
	if err != nil {
		return err
	}
	if err := c.overlap(ctx, srcPin, to); err != nil {
		return err
	}
	entries, err := c.bud.tree(ctx, c.src, from)
	if err != nil {
		return err
	}
	prefix := strings.TrimSuffix(from, "/") + "/"
	if err := c.names(entries, prefix); err != nil {
		return err
	}
	if err := c.directory(ctx, to, c.replace); err != nil {
		return err
	}
	dstPin, err := pinRoot(ctx, c.dst, to)
	if err != nil {
		return err
	}
	dest := func(e files.Entry) string {
		return strings.TrimSuffix(to, "/") + "/" + strings.TrimPrefix(e.Path, prefix)
	}
	// Directories first, shallow before deep.
	dirs := slices.DeleteFunc(slices.Clone(entries), func(e files.Entry) bool { return !e.IsDir })
	slices.SortStableFunc(dirs, func(a, b files.Entry) int { return strings.Count(a.Path, "/") - strings.Count(b.Path, "/") })
	for _, e := range dirs {
		if err := dstPin.check(ctx, path.Dir(dest(e))); err != nil {
			return err
		}
		if err := c.directory(ctx, dest(e), true); err != nil {
			return err
		}
	}
	c.members = len(entries)
	for _, e := range entries {
		if e.IsDir {
			continue
		}
		if err := srcPin.check(ctx, path.Dir(e.Path)); err != nil {
			return err
		}
		if err := dstPin.check(ctx, path.Dir(dest(e))); err != nil {
			return err
		}
		if err := c.file(ctx, e.Path, dest(e)); err != nil {
			return err
		}
	}
	return nil
}

// overlap refuses a destination that is, or lies inside or above, the
// source folder on the same file system, compared on canonical paths so
// that links and a second source id on the same server do not hide it.
// Writing there would overwrite files of the tree before they are read.
func (c *copier) overlap(ctx context.Context, src pin, to string) error {
	if !c.sameSource && !c.sameServer {
		return c.overlapLocal(ctx, src, to)
	}
	parent, err := c.dst.Stat(ctx, path.Dir(to), true)
	switch {
	case fault.Is(err, fault.FileNotFound):
		return nil // nothing can be written below a missing folder
	case err != nil:
		return err
	}
	dst := path.Join(parent.Path, path.Base(to))
	if dst == src.real || c.fold && strings.EqualFold(dst, src.real) || nested(src.real, dst, c.fold) {
		return errOverlap
	}
	return nil
}

// caseError is a copy refused because two names below the folder differ
// only in case and the destination does not tell them apart; rel is the
// second one relative to the folder.
type caseError struct{ rel string }

func (e *caseError) Error() string { return errCase.Error() + ": " + e.rel }
func (e *caseError) Unwrap() error { return errCase }

var (
	errCase      = fault.New(fault.FileConflict, "Names differ only in case")
	errBackslash = fault.New(fault.TransferUnavailable, "A name in the folder contains a backslash")
)

// names refuses a tree whose names the destination cannot take as they
// are, before anything is written. A backslash is an ordinary character on
// SFTP but a separator on SMB and Windows, so it stays within its source.
// A case-insensitive destination would store names that differ only in
// case under one name: one would overwrite the other (or two folders
// would merge) while the copy reports success.
func (c *copier) names(entries []files.Entry, prefix string) error {
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, prefix)
		if !c.sameSource && strings.ContainsRune(rel, '\\') {
			return errBackslash
		}
		if !c.fold {
			continue
		}
		key := strings.ToUpper(rel)
		if _, dup := seen[key]; dup {
			return &caseError{rel: rel}
		}
		seen[key] = struct{}{}
	}
	return nil
}

// pin is the canonical form of a copy root on its backend (Stat with
// follow resolves links: REALPATH on SFTP). Requests name paths and the
// server resolves links in their directories, so a local user may replace
// a directory of either tree by a link while the copy runs. Before a
// file is read or written, and before a directory is created, its
// directory must still resolve to the root's canonical path plus the
// relative path. The writer and the walk check again inside their own
// steps; one round trip between check and request remains.
type pin struct {
	b          files.Backend
	root, real string
}

func pinRoot(ctx context.Context, b files.Backend, root string) (pin, error) {
	e, err := b.Stat(ctx, root, true)
	if err != nil {
		return pin{}, err
	}
	return pin{b: b, root: strings.TrimSuffix(root, "/"), real: e.Path}, nil
}

func (p pin) check(ctx context.Context, dir string) error {
	want := p.real
	if dir != p.root && dir != "/" {
		want = path.Join(p.real, strings.TrimPrefix(dir, p.root+"/"))
	}
	e, err := p.b.Stat(ctx, dir, true)
	if err != nil {
		return err
	}
	if e.Path != want || !e.IsDir {
		return fault.New(fault.SourceChanged, "")
	}
	return nil
}

// directory makes sure p is a directory of dst: an existing one is kept
// when allowed, anything else at p is a conflict (_ensure_directory).
func (c *copier) directory(ctx context.Context, p string, allowExisting bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e, err := c.dst.Stat(ctx, p, false)
	switch {
	case err == nil && e.IsDir && !e.IsSymlink && allowExisting:
		return nil
	case err == nil:
		return fault.New(fault.FileConflict, "")
	case !fault.Is(err, fault.FileNotFound):
		return err
	}
	return c.dst.Mkdir(ctx, p)
}

// file streams one regular file through the destination's atomic writer.
func (c *copier) file(ctx context.Context, from, to string) error {
	rd, err := c.src.Open(ctx, from, files.Range{Length: -1})
	if err != nil {
		return err
	}
	defer rd.Close()
	size := rd.Entry().Size
	if err := c.bud.declare(size); err != nil {
		return err
	}
	src := &meter{r: rd, ctx: ctx, on: func(n int64) {
		c.bud.used += n
		if c.progress != nil {
			c.progress(from, c.bud.used, size)
		}
	}}
	// A cancel after the writer returned is too late for this file; the
	// next one stops on it.
	_, err = c.dst.Write(ctx, to, bufReader(src, c.chunk), files.WriteOptions{
		Exclusive: !c.replace, Strategy: files.StrategyAtomic, Size: size,
	})
	return err
}

// meter counts what passes through r and stops when ctx ends.
type meter struct {
	r   io.Reader
	ctx context.Context
	on  func(n int64)
}

func (m *meter) Read(p []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := m.r.Read(p)
	if n > 0 {
		m.on(int64(n))
	}
	return n, err
}

// bufReader bounds the reads of a writer that asks for more at once.
func bufReader(r io.Reader, chunk int) io.Reader { return &chunked{r: r, n: chunk} }

type chunked struct {
	r io.Reader
	n int
}

func (c *chunked) Read(p []byte) (int, error) {
	if len(p) > c.n {
		p = p[:c.n]
	}
	return c.r.Read(p)
}
