package local

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// maxEditorBytes bounds the revision check when the caller gives no
// MaxBytes (MAX_EDITOR_FILE_SIZE).
const maxEditorBytes = 5 << 20

// writeChunk is the size of one write call.
const writeChunk = 256 << 10

// writeJob is one Write: a staging file beside the target, published
// with one rename.
type writeJob struct {
	b      *Backend
	o      files.WriteOptions
	editor bool
	dir    *os.File
	name   string // last element of the target, file system bytes
	tmp    string // name of the staging file in dir
	exists bool
	orig   unix.Stat_t
	rev    string
}

// Write implements files.Backend. The content goes into a hidden staging
// file in the target's directory (created exclusively, without following
// links), is synced, and then replaces the target with rename(2), or
// takes a new name with a rename that never replaces. A replacement
// keeps the permission bits and owner of the file it replaces; when the
// owner cannot be kept nothing is replaced. The staging file is removed
// on every failure.
func (b *Backend) Write(ctx context.Context, p string, src io.Reader, o files.WriteOptions) (files.WriteResult, error) {
	if err := b.writable(ctx, p); err != nil {
		return files.WriteResult{}, err
	}
	if o.Strategy != "" && o.Strategy != files.StrategyAtomic {
		return files.WriteResult{}, fault.New(fault.AtomicReplaceUnavailable, "")
	}
	dirPath, name, err := leaf(p)
	if err != nil {
		return files.WriteResult{}, err
	}
	if err := reservedName(name); err != nil {
		return files.WriteResult{}, err
	}
	d, err := b.dir(ctx, dirPath)
	if err != nil {
		return files.WriteResult{}, err
	}
	closeDir := true
	defer func() {
		if closeDir {
			b.closeFile(d)
		}
	}()
	if err := b.markerAt(ctx, d, name); err != nil {
		return files.WriteResult{}, err
	}
	j := &writeJob{b: b, o: o, editor: o.ExpectedRevision != "", dir: d, name: name}
	if err := j.inspect(ctx); err != nil {
		return files.WriteResult{}, err
	}
	res, err := j.run(ctx, src)
	if err != nil && j.tmp != "" {
		// The staging file is removed, later if the source is busy; the
		// directory stays open until then.
		tmp := j.tmp
		closeDir = false
		cleanup(b.src.lim, func() error {
			_ = unix.Unlinkat(fd(d), tmp, 0)
			return d.Close()
		})
	}
	return res, err
}

// fails returns the code of a rule that differs between editor and
// transfer.
func (j *writeJob) fails(editor, transfer fault.Code, message string) error {
	if j.editor {
		return fault.New(editor, message)
	}
	return fault.New(transfer, "")
}

func (j *writeJob) inspect(ctx context.Context) error {
	st, err := j.b.lstatAt(ctx, j.dir, j.name)
	switch {
	case errors.Is(err, unix.ENOENT):
		if j.editor {
			return fault.New(fault.EditConflict, msgFileChanged)
		}
		return nil
	case err != nil:
		return mapErr(err)
	}
	j.exists, j.orig = true, st
	switch {
	case j.o.Exclusive:
		return fault.New(fault.FileConflict, "")
	case isType(&st, unix.S_IFLNK):
		// A link is never written through (Capabilities.SymlinkTargets).
		return fault.New(fault.UnsupportedOperation, "")
	case isType(&st, unix.S_IFDIR):
		return j.fails(fault.FileConflict, fault.AtomicReplaceUnavailable, "")
	case !isType(&st, unix.S_IFREG):
		return errSpecialFile
	case st.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0:
		return j.fails(fault.EditMetadataUnsupported, fault.AtomicReplaceUnavailable, msgSpecialBits)
	}
	if j.editor {
		rev, err := j.revision(ctx)
		if err != nil {
			return err
		}
		if rev != j.o.ExpectedRevision {
			return fault.New(fault.EditConflict, msgFileChanged)
		}
		j.rev = rev
	}
	return nil
}

// revision reads the target and returns its revision, or "" when it is
// larger than the editor limit.
func (j *writeJob) revision(ctx context.Context) (string, error) {
	limit := j.o.MaxBytes
	if limit <= 0 {
		limit = maxEditorBytes
	}
	f, _, err := j.b.openRegular(ctx, j.dir, j.name)
	if err != nil {
		return "", err
	}
	defer j.b.closeFile(f)
	h := sha256.New()
	n, err := call(ctx, j.b.src.lim, func() (int64, error) { return io.Copy(h, io.LimitReader(f, limit+1)) }, nil)
	if err != nil {
		return "", mapErr(err)
	}
	if n > limit {
		return "", nil
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// createMode is the mode the staging file is created with: owner-only
// while a replacement or a private file is written, otherwise the
// configured mode or what the umask leaves of 0666.
func (j *writeJob) createMode() (mode uint32, exact bool) {
	switch {
	case j.exists || j.editor || j.o.Private:
		return 0o600, false
	case j.b.src.Def.FileMode != 0:
		return 0o600, true
	}
	return 0o666, false
}

func (j *writeJob) run(ctx context.Context, src io.Reader) (files.WriteResult, error) {
	b := j.b
	purpose := "write"
	if j.editor {
		purpose = "tmp"
	}
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	tmp := ".webssh-" + purpose + "-" + hex.EncodeToString(rnd[:]) + ".tmp"
	mode, exact := j.createMode()
	f, err := createStaging(ctx, b.src.lim, fd(j.dir), tmp, mode, unix.Openat)
	if err != nil {
		return files.WriteResult{}, mapWriteErr(err)
	}
	j.tmp = tmp
	defer b.closeFile(f)
	s := &counter{src: src, size: j.o.Size, max: j.o.MaxBytes, h: sha256.New()}
	if err := j.copy(ctx, f, s); err != nil {
		return files.WriteResult{}, err
	}
	if err := j.finish(ctx, f, exact, s.n); err != nil {
		return files.WriteResult{}, err
	}
	if err := j.publish(ctx); err != nil {
		return files.WriteResult{}, err
	}
	j.tmp = ""
	// The new name is durable once the directory is synced; a failure here
	// leaves the content in place, so it is not reported.
	_ = do(ctx, b.src.lim, func() error { return unix.Fsync(fd(j.dir)) })
	return files.WriteResult{Revision: hex.EncodeToString(s.h.Sum(nil)), Size: s.n}, nil
}

// copy streams the content into the staging file.
func (j *writeJob) copy(ctx context.Context, f *os.File, s *counter) error {
	buf := make([]byte, writeChunk)
	for {
		n, rerr := s.Read(ctx, buf)
		// A source closed meanwhile (revoked, demoted, shut down) ends
		// the write; Write removes the staging file.
		if j.b.isClosed() {
			return errClosed
		}
		if n > 0 {
			chunk := buf[:n]
			// A write that timed out may still run on buf; the copy ends
			// with the error, so buf is never reused.
			if err := do(ctx, j.b.src.lim, func() error { _, err := f.Write(chunk); return err }); err != nil {
				return mapWriteErr(err)
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// syncRate is the slowest write-back the final fsync is given time for:
// the data of a large upload may still be in the page cache, and a
// network mount flushes it only now.
const syncRate = 8 << 20 // bytes per second

// finish gives the staging file its final bits and owner and syncs it.
func (j *writeJob) finish(ctx context.Context, f *os.File, exact bool, size int64) error {
	limit := j.b.src.lim.timeout + time.Duration(size/syncRate)*time.Second
	_, err := callFor(ctx, j.b.src.lim, limit, func() (struct{}, error) { return struct{}{}, j.syncMeta(f, exact) }, nil)
	return mapWriteErr(err)
}

func (j *writeJob) syncMeta(f *os.File, exact bool) error {
	switch {
	case j.exists:
		var st unix.Stat_t
		if err := unix.Fstat(fd(f), &st); err != nil {
			return err
		}
		if st.Uid != j.orig.Uid || st.Gid != j.orig.Gid {
			if err := unix.Fchown(fd(f), int(j.orig.Uid), int(j.orig.Gid)); err != nil {
				return j.fails(fault.EditMetadataUnsupported, fault.AtomicReplaceUnavailable,
					"The file owner or group cannot be preserved by this save method.")
			}
		}
		if err := unix.Fchmod(fd(f), j.orig.Mode&0o777); err != nil {
			return err
		}
	case exact:
		if err := unix.Fchmod(fd(f), uint32(j.b.src.Def.FileMode.Perm())); err != nil {
			return err
		}
	}
	return unix.Fsync(fd(f))
}

// publish installs the staging file under the target name, unless the
// source was closed while the content was written or its directory is no
// longer at the configured path (anchored): the mount went away during
// the upload.
func (j *writeJob) publish(ctx context.Context) error {
	if err := j.b.anchored(ctx); err != nil {
		return err
	}
	if err := j.b.inside(ctx, j.dir); err != nil {
		return err
	}
	if !j.exists {
		err := do(ctx, j.b.src.lim, func() error { return renameNoReplace(j.dir, j.tmp, j.dir, j.name) })
		return mapMutationErr(err)
	}
	// The replacement takes over the bits and owner seen at the start, so
	// a change of them meanwhile counts like a change of the content.
	st, err := j.b.lstatAt(ctx, j.dir, j.name)
	if err != nil || !sameObject(&st, &j.orig) || st.Size != j.orig.Size || st.Mtim != j.orig.Mtim ||
		st.Mode != j.orig.Mode || st.Uid != j.orig.Uid || st.Gid != j.orig.Gid {
		return j.fails(fault.EditConflict, fault.FileConflict, msgFileChanged)
	}
	if j.editor {
		rev, err := j.revision(ctx)
		if err != nil {
			return err
		}
		if rev != j.rev {
			return fault.New(fault.EditConflict, msgFileChanged)
		}
	}
	return mapMutationErr(do(ctx, j.b.src.lim, func() error { return unix.Renameat(fd(j.dir), j.tmp, fd(j.dir), j.name) }))
}

// counter counts, bounds and hashes the bytes of a write.
type counter struct {
	src  io.Reader
	n    int64
	size int64 // declared length or -1
	max  int64 // 0: no bound
	h    hash.Hash
}

// Read reads the next part of the content. A violated bound is a
// classified error; io.EOF ends a content of the declared length.
func (c *counter) Read(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, mapErr(err)
	}
	n, err := c.src.Read(p)
	c.n += int64(n)
	_, _ = c.h.Write(p[:n])
	_, failed := fault.From(err)
	end := err == io.EOF && !failed
	switch {
	case c.max > 0 && c.n > c.max:
		return 0, fault.New(fault.LimitExceeded, "")
	case c.size >= 0 && c.n > c.size, end && c.size >= 0 && c.n != c.size:
		return 0, fault.New(fault.SourceChanged, "")
	case failed:
		return n, err
	case err != nil && !end:
		return n, fault.Wrap(fault.SourceChanged, err, "")
	}
	return n, err
}

// openatFunc is unix.Openat.
type openatFunc func(dirfd int, path string, flags int, mode uint32) (int, error)

// created is the outcome of a staging create, handed over whole so that
// a create the caller gave up on is cleaned up whatever its outcome.
type created struct {
	f   *os.File
	err error
}

// createStaging creates the staging file tmp in the directory dir, on a
// duplicate of its descriptor: a create that outlives its caller (a
// hanging mount) still has the directory to remove the file from, and
// the duplicate is closed once it is done.
func createStaging(ctx context.Context, l *limiter, dir int, tmp string, mode uint32, open openatFunc) (*os.File, error) {
	dup, err := unix.FcntlInt(uintptr(dir), unix.F_DUPFD_CLOEXEC, 0) // #nosec G115 -- a descriptor is not negative
	if err != nil {
		return nil, err
	}
	r, err := call(ctx, l, func() (created, error) {
		n, err := open(dup, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
		if err != nil {
			return created{err: err}, nil
		}
		return created{f: os.NewFile(uintptr(n), tmp)}, nil // #nosec G115 -- a descriptor from openat is not negative
	}, func(r created) {
		if r.f != nil {
			_ = r.f.Close()
			_ = unix.Unlinkat(dup, tmp, 0)
		}
		_ = unix.Close(dup)
	})
	if _, running := errors.AsType[stillRunning](err); running {
		return nil, err // the late outcome is cleaned up with the duplicate
	}
	_ = unix.Close(dup)
	if err != nil {
		return nil, err
	}
	return r.f, r.err
}
