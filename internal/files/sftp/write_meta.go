package sftp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path"

	pkgsftp "github.com/pkg/sftp"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// snapshot is the permission state a replacement keeps (permission_snapshot
// of app/file_mutations.py): type, permission and special bits, size,
// modification time and owner.
type snapshot struct {
	dir      bool
	perm     uint32
	special  uint32
	size     uint64
	mtime    uint32
	owner    bool
	uid, gid uint32
}

func snapshotOf(a attrs) (snapshot, bool) {
	if !a.has(attrPermissions) || !isRegular(a.mode) && !isDir(a.mode) {
		return snapshot{}, false
	}
	return snapshot{
		dir: isDir(a.mode), perm: a.mode & 0o777, special: a.mode & 0o7000,
		size: a.size, mtime: a.mtime, owner: a.has(attrUIDGID), uid: a.uid, gid: a.gid,
	}, true
}

func snapshotOfStat(st *pkgsftp.FileStat) (snapshot, bool) {
	return snapshotOf(attrs{
		flags: attrSize | attrUIDGID | attrPermissions | attrACModTime,
		size:  st.Size, uid: st.UID, gid: st.GID, mode: st.Mode, mtime: st.Mtime,
	})
}

// hidesPerm reports whether an FSTAT answer has the form Win32-OpenSSH
// gives whatever the permission bits of the file are: 0666, or 0444 for a
// read-only file, with no special bits (#345). Only such an answer is
// checked against LSTAT; any other answer stands as it is.
func hidesPerm(s snapshot) bool {
	return !s.dir && s.special == 0 && (s.perm == 0o666 || s.perm == 0o444)
}

// pathPerm reads the permission bits of an open file from LSTAT on its
// path p, for a server whose FSTAT does not report them (hidesPerm).
// handle is what FSTAT returned. ok is false unless handle has that form
// and p names a regular file (LSTAT follows no link) whose size,
// modification time and owner equal those of the handle, and whose owner
// write bit agrees with the read-only state FSTAT shows, so the answer
// describes the object behind the handle and not something else under
// its name. On a server that reports the bits on FSTAT, as OpenSSH for
// Unix does, LSTAT is asked only for a file whose bits are 0666 or 0444.
func (b *Backend) pathPerm(ctx context.Context, p string, handle snapshot) (got snapshot, ok bool, err error) {
	if !hidesPerm(handle) {
		return snapshot{}, false, nil
	}
	a, err := b.w.lstat(ctx, p)
	if err != nil {
		return snapshot{}, false, err
	}
	got, ok = snapshotOf(a)
	if !ok || got.dir || !isRegular(a.mode) || (got.perm&0o200 == 0) != (handle.perm == 0o444) {
		return snapshot{}, false, nil
	}
	same := got
	same.perm, same.special = handle.perm, handle.special
	return got, same == handle, nil
}

// keepMetadata gives the staged file the owner and permission bits of the
// file it replaces and checks them on the handle (FSTAT), or on the
// staging path where FSTAT does not report the bits (pathPerm).
func (j *writeJob) keepMetadata(ctx context.Context, f *pkgsftp.File) error {
	b := j.b
	rctx, cancel := b.request(ctx, true)
	defer cancel()
	if err := j.unchanged(rctx); err != nil {
		return err
	}
	st, err := b.fstat(rctx, f)
	if err != nil {
		return b.mapErr(err, false)
	}
	staged, _ := snapshotOfStat(st)
	orig := j.original
	if orig.owner && staged.uid != orig.uid {
		return j.fails(fault.EditMetadataUnsupported, fault.AtomicReplaceUnavailable, msgOwnerKept)
	}
	if orig.owner && staged.gid != orig.gid {
		if j.editor {
			return fault.New(fault.EditMetadataUnsupported, msgOwnerKept)
		}
		// Shared directories often give new files the user's primary
		// group; an owner who belongs to the original group may restore it.
		if _, err := await(rctx, func() (struct{}, error) {
			return struct{}{}, f.Chown(int(orig.uid), int(orig.gid))
		}, nil); err != nil {
			return fault.Wrap(fault.AtomicReplaceUnavailable, err, "")
		}
	}
	if _, err := await(rctx, func() (struct{}, error) { return struct{}{}, f.Chmod(os.FileMode(orig.perm)) }, nil); err != nil {
		return j.fails(fault.EditMetadataUnsupported, fault.AtomicReplaceUnavailable, msgOwnerKept)
	}
	if st, err = b.fstat(rctx, f); err != nil {
		return b.mapErr(err, false)
	}
	got, _ := snapshotOfStat(st)
	if got.special != 0 || orig.owner && (got.uid != orig.uid || got.gid != orig.gid) {
		return j.fails(fault.EditMetadataUnsupported, fault.AtomicReplaceUnavailable, msgOwnerKept)
	}
	if got.perm == orig.perm && !hidesPerm(got) {
		return nil
	}
	lst, ok, err := b.pathPerm(rctx, j.tmp, got)
	if err != nil {
		return b.mapErr(err, false)
	}
	if !ok || lst.perm != orig.perm || lst.special != 0 {
		return j.fails(fault.EditMetadataUnsupported, fault.AtomicReplaceUnavailable, msgOwnerKept)
	}
	return nil
}

// stagingPath is a hidden sibling of p whose length does not depend on the
// name of p (staging_path of the Python release).
func stagingPath(p, purpose string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return path.Join(path.Dir(p), ".webssh-"+purpose+"-"+hex.EncodeToString(b[:])+".tmp")
}

// Failures of the source stream, told apart from those of the server.
var (
	errSourceLimit  = errors.New("source exceeds the limit")
	errSourceLength = errors.New("source length differs from the declared size")
)

// source counts, bounds and hashes the bytes of a write.
type source struct {
	ctx  context.Context
	r    io.Reader
	n    int64
	size int64 // declared length or -1
	max  int64 // 0: no bound
	h    hash.Hash
	err  error // first failure of the stream itself
}

func newSource(ctx context.Context, r io.Reader, o files.WriteOptions) *source {
	return &source{ctx: ctx, r: r, size: o.Size, max: o.MaxBytes, h: sha256.New()}
}

// Size tells pkg/sftp that the length is unknown, so it writes with its
// full concurrency.
func (s *source) Size() int64 { return -1 }

func (s *source) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if err := s.ctx.Err(); err != nil {
		s.err = err
		return 0, err
	}
	n, err := s.r.Read(p)
	s.n += int64(n)
	s.h.Write(p[:n])
	// A classified failure of the source (another backend) may wrap
	// io.EOF, a closed connection; it does not end the stream.
	_, failed := fault.From(err)
	end := errors.Is(err, io.EOF) && !failed
	switch {
	case s.max > 0 && s.n > s.max:
		s.err = errSourceLimit
	case s.size >= 0 && s.n > s.size:
		s.err = errSourceLength
	case end && s.size >= 0 && s.n != s.size:
		s.err = errSourceLength
	case err != nil && !end:
		s.err = err
	}
	if s.err != nil {
		return n, s.err
	}
	return n, err
}

// fault classifies a failure of the stream; nil when the stream was fine.
func (s *source) fault() error {
	if fe, ok := fault.From(s.err); ok {
		return fe
	}
	switch {
	case s.err == nil:
		return nil
	case errors.Is(s.err, errSourceLimit):
		return fault.Wrap(fault.LimitExceeded, s.err, "")
	case errors.Is(s.err, context.Canceled):
		return fault.Wrap(fault.FileCancelled, s.err, "")
	case errors.Is(s.err, context.DeadlineExceeded):
		return fault.Wrap(fault.FileTimeout, s.err, "")
	}
	return fault.Wrap(fault.SourceChanged, s.err, "")
}

// revisionOf reads the file at p and returns its revision, or "" when it
// is larger than limit (then it cannot be the revision the editor
// opened).
func (b *Backend) revisionOf(ctx context.Context, p string, limit int64) (string, error) {
	f, err := b.openFile(ctx, p, os.O_RDONLY)
	if err != nil {
		return "", b.mapErr(err, false)
	}
	defer closeFile(f)
	h := sha256.New()
	n, err := await(ctx, func() (int64, error) { return io.Copy(h, io.LimitReader(f, limit+1)) }, nil)
	if err != nil {
		return "", b.mapErr(err, false)
	}
	if n > limit {
		return "", nil
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
