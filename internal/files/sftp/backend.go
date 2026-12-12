package sftp

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/netip"
	"os"
	"path"
	"sync"
	"time"
	"unicode/utf8"

	pkgsftp "github.com/pkg/sftp"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// Backend is a files.Backend on one SFTP channel. It is safe for
// concurrent use: requests of different callers are in flight at the same
// time.
type Backend struct {
	r     *router
	w     wire
	lib   *pkgsftp.Client
	o     Options
	caps  files.Capabilities
	chunk int
	// lsetstat: the server offers lsetstat@openssh.com, which permission
	// changes need.
	lsetstat bool

	// onClose runs once after the channel closed (Quick SFTP closes its
	// connection and releases its quota there).
	onClose func()
	once    sync.Once

	// route is the path of a Quick SFTP connection (files.Routed).
	route  client.Route
	routed bool

	// staging holds the temporary files of writes that are running or
	// whose file could not be deleted.
	staging files.LeftoverSet
}

// Route implements files.Routed for a Quick SFTP source. A terminal
// session source reports no route: it ends with its session.
func (b *Backend) Route() (netip.Addr, []string, bool) {
	return b.route.Peer, b.route.Onward, b.routed
}

// Open starts SFTP on ch, the data stream of the SFTP subsystem
// (client.Conn.Subsystem), and probes what the server supports. The
// backend owns ch from then on; on error ch is closed.
func Open(ctx context.Context, ch io.ReadWriteCloser, o Options) (*Backend, error) {
	o = o.withDefaults()
	r := newRouter(ch, limits{maxName: o.MaxNameBytes, maxHandle: o.MaxHandleBytes, maxMetadata: o.MaxMetadataBytes},
		o.MaxPacketBytes, o.OperationTimeout)
	b := &Backend{r: r, w: wire{r}, o: o}
	ctx, cancel := context.WithTimeout(ctx, o.OperationTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { r.fail(ctx.Err()) })
	type result struct {
		c   *pkgsftp.Client
		err error
	}
	got := make(chan result, 1)
	go func() {
		// Requests carry one chunk at most; the prefetch and the
		// concurrent writes keep o.Prefetch of them in flight.
		c, err := pkgsftp.NewClientPipe(lib{r}, lib{r},
			pkgsftp.MaxPacketUnchecked(o.ChunkBytes),
			pkgsftp.UseConcurrentReads(true),
			pkgsftp.UseConcurrentWrites(true),
			pkgsftp.UseFstat(true),
			pkgsftp.MaxConcurrentRequestsPerFile(o.Prefetch),
		)
		got <- result{c, err}
	}()
	res := <-got
	if !stop() || res.err != nil {
		if res.c != nil {
			_ = res.c.Close()
		}
		r.close()
		err := res.err
		if err == nil {
			err = ctx.Err()
		}
		return nil, b.mapErr(&transportError{sent: true, err: errors.Join(err, ctx.Err())}, false)
	}
	b.lib = res.c
	b.chunk = o.ChunkBytes
	if lim, err := b.w.limits(ctx); err == nil {
		// limits@openssh.com: never ask for more than the server reads or
		// writes in one request.
		for _, v := range []uint64{lim.read, lim.write} {
			if v > 0 && v < uint64(b.chunk) { // #nosec G115 -- chunk is positive (withDefaults)
				b.chunk = int(v) // #nosec G115 -- v is below chunk, an int
			}
		}
	} else if b.r.cause() != nil {
		_ = b.Close()
		return nil, b.mapErr(err, false)
	}
	b.caps = b.capabilities()
	return b, nil
}

func (b *Backend) capabilities() files.Capabilities {
	ext := b.r.extensions()
	c := files.Capabilities{Ops: files.CapAll, SymlinkTargets: true, RootWritable: true}
	if ext[extPosixRename] == "1" {
		c.Replace = []files.Strategy{files.StrategyAtomic}
	}
	b.lsetstat = ext[extLsetstat] == "1"
	return c
}

// Capabilities implements files.Backend. Permission changes follow the
// admin switch as it is now.
func (b *Backend) Capabilities() files.Capabilities {
	c := b.caps
	if !b.lsetstat {
		return c
	}
	on := b.o.ChmodEnabled
	if b.o.ChmodSwitch != nil {
		on = b.o.ChmodSwitch()
	}
	if on {
		c.Ops |= files.CapChmod
	} else {
		c.ChmodOff = true
	}
	return c
}

// Extensions returns the extensions the server announced (name to data).
func (b *Backend) Extensions() map[string]string {
	return maps.Clone(b.r.extensions())
}

// Done is closed when the channel ended, by Close or by a failure.
func (b *Backend) Done() <-chan struct{} { return b.r.done }

// Close implements files.Backend. Listings and readers on the backend
// fail from then on.
func (b *Backend) Close() error {
	b.once.Do(func() {
		b.removeStaging()
		b.r.close()
		if b.lib != nil {
			_ = b.lib.Close()
		}
		if b.onClose != nil {
			b.onClose()
		}
	})
	return nil
}

// closeCleanup bounds the deletion of the temporary files of interrupted
// writes when the backend closes.
const closeCleanup = 5 * time.Second

// removeStaging deletes the temporary files of the writes still running
// while the channel is up: a revoked session or a shutdown ends them, and
// their own cleanup would come too late. A file that cannot be deleted
// stays a leftover (Leftovers).
func (b *Backend) removeStaging() {
	paths := b.staging.List()
	if len(paths) == 0 || b.r.cause() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(closeCleanup, b.o.MutationTimeout))
	defer cancel()
	// A request waits for the channel to take its packet without a
	// deadline; a server that no longer reads is cut off at the deadline,
	// which ends the waiting requests.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, p := range paths {
			if b.removeOwnTemp(ctx, p) {
				b.staging.Remove(p)
			}
		}
	}()
	select {
	case <-done:
	case <-ctx.Done():
		b.r.fail(errStalled)
		<-done
	}
}

// removeOwnTemp deletes the temporary file p of a write when it still is
// a regular file. It reports true when p is gone or no longer a regular
// file, which is then never deleted.
func (b *Backend) removeOwnTemp(ctx context.Context, p string) bool {
	a, err := b.w.lstat(ctx, p)
	switch {
	case isStatus(err, fxNoSuchFile):
		return true
	case err != nil:
		return false
	case !isRegular(a.mode):
		return true
	}
	err = b.w.remove(ctx, p)
	if isStatus(err, fxPermissionDenied) && a.has(attrPermissions) && a.mode&0o200 == 0 && b.makeWritable(ctx, p, a) {
		err = b.w.remove(ctx, p)
	}
	return err == nil || isStatus(err, fxNoSuchFile)
}

// makeWritable gives the read-only temporary file p the bits 0600, so
// that it can be deleted: Windows refuses to delete a read-only file, and
// a staging file that took the bits of a read-only original is one.
// Win32-OpenSSH refuses lsetstat on it too, so the change goes through a
// handle whose FSTAT must show the regular file that LSTAT saw (a).
func (b *Backend) makeWritable(ctx context.Context, p string, a attrs) bool {
	f, err := b.openFile(ctx, p, os.O_RDONLY)
	if err != nil {
		return false
	}
	defer closeFile(f)
	st, err := b.fstat(ctx, f)
	if err != nil {
		return false
	}
	seen, _ := snapshotOf(a)
	got, ok := snapshotOfStat(st)
	if !ok || !hidesPerm(got) || got.perm == seen.perm {
		// Only where FSTAT hides the bits: a server that reports them
		// does not refuse to delete a file for being read-only.
		return false
	}
	got.perm, got.special = seen.perm, seen.special
	if got != seen {
		return false
	}
	_, err = await(ctx, func() (struct{}, error) { return struct{}{}, f.Chmod(0o600) }, nil)
	return err == nil
}

// Leftovers implements files.LeftoverReporter: the temporary files that
// could not be deleted because the channel was gone.
func (b *Backend) Leftovers() []string { return b.staging.List() }

// begin checks the backend and ctx before an operation and bounds it.
func (b *Backend) begin(ctx context.Context, mutation bool) (context.Context, context.CancelFunc, error) {
	if b.r.cause() != nil {
		return nil, nil, fault.New(fault.SourceUnavailable, "")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, b.mapErr(err, false)
	}
	bound := b.o.OperationTimeout
	if mutation {
		bound = b.o.MutationTimeout
	}
	c, cancel := context.WithTimeout(ctx, bound)
	return c, cancel, nil
}

// Home implements files.Backend: the login directory.
func (b *Backend) Home(ctx context.Context) (string, error) {
	ctx, cancel, err := b.begin(ctx, false)
	if err != nil {
		return "", err
	}
	defer cancel()
	p, err := b.w.resolve(ctx, ".")
	if err != nil {
		return "", b.mapErr(err, false)
	}
	clean, err := files.Clean(p)
	if err != nil {
		return "/", nil
	}
	return clean, nil
}

// Stat implements files.Backend.
func (b *Backend) Stat(ctx context.Context, p string, follow bool) (files.Entry, error) {
	ctx, cancel, err := b.begin(ctx, false)
	if err != nil {
		return files.Entry{}, err
	}
	defer cancel()
	if !follow {
		a, err := b.w.lstat(ctx, p)
		if err != nil {
			return files.Entry{}, b.mapErr(err, false)
		}
		return entryOf(p, path.Base(p), a), nil
	}
	// The target is described under its canonical path (REALPATH), which
	// the file layer opens instead of the link.
	target, err := b.w.resolve(ctx, p)
	if err != nil {
		return files.Entry{}, b.mapErr(err, false)
	}
	if target, err = files.Clean(target); err != nil {
		return files.Entry{}, fault.New(fault.UnsupportedOperation, "")
	}
	a, err := b.w.stat(ctx, target)
	if err != nil {
		return files.Entry{}, b.mapErr(err, false)
	}
	return entryOf(target, path.Base(target), a), nil
}

// Mkdir implements files.Backend.
func (b *Backend) Mkdir(ctx context.Context, p string) error {
	ctx, cancel, err := b.begin(ctx, true)
	if err != nil {
		return err
	}
	defer cancel()
	err = b.w.mkdir(ctx, p)
	if isStatus(err, fxFailure) && b.exists(ctx, p) {
		return fault.New(fault.FileConflict, "")
	}
	return b.mapErr(err, true)
}

// exists reports whether p exists (lstat); unknown counts as no.
func (b *Backend) exists(ctx context.Context, p string) bool {
	_, err := b.w.lstat(ctx, p)
	return err == nil
}

// Rename implements files.Backend: never replacing, as SSH_FXP_RENAME on
// OpenSSH and the Python release.
func (b *Backend) Rename(ctx context.Context, from, to string) error {
	ctx, cancel, err := b.begin(ctx, true)
	if err != nil {
		return err
	}
	defer cancel()
	if from == to || files.Within(from, to, false) {
		return fault.New(fault.InvalidRequest, "")
	}
	if _, err := b.w.lstat(ctx, from); err != nil {
		return b.mapErr(err, false)
	}
	if b.exists(ctx, to) {
		return fault.New(fault.FileConflict, "")
	}
	err = b.w.rename(ctx, from, to)
	if isStatus(err, fxFailure) && b.exists(ctx, to) {
		return fault.New(fault.FileConflict, "")
	}
	return b.mapErr(err, true)
}

// File type bits of st_mode.
const (
	modeType    = 0o170000
	modeDir     = 0o040000
	modeRegular = 0o100000
	modeLink    = 0o120000
)

func isDir(m uint32) bool     { return m&modeType == modeDir }
func isRegular(m uint32) bool { return m&modeType == modeRegular }
func isLink(m uint32) bool    { return m&modeType == modeLink }

func entryOf(p, name string, a attrs) files.Entry {
	e := files.Entry{
		Name: name, Path: p, Size: int64(min(a.size, 1<<63-1)), Mode: a.mode,
		IsDir: isDir(a.mode), IsSymlink: isLink(a.mode),
	}
	if a.has(attrACModTime) {
		e.ModTime = time.Unix(int64(a.mtime), 0).UTC()
	}
	if a.has(attrUIDGID) {
		e.Owner = &files.Owner{UID: a.uid, GID: a.gid}
	}
	return e
}

// strictName is the rule for names a tree operation descends into: one
// valid UTF-8 component without slash or NUL. Names of the server are
// escaped to valid UTF-8 when they are read (files.EscapeRaw). Unlike
// Python's _is_safe_transfer_entry_name a backslash passes: it is an
// ordinary character here, and refusing it made the whole folder
// undeletable; copies to another source refuse it themselves.
func strictName(n string) bool {
	if n == "" || n == "." || n == ".." || !utf8.ValidString(n) {
		return false
	}
	for i := range len(n) {
		if c := n[i]; c == '/' || c == 0 {
			return false
		}
	}
	return true
}

var _ files.Backend = (*Backend)(nil)
var _ files.LeftoverReporter = (*Backend)(nil)
var _ files.Routed = (*Backend)(nil)
