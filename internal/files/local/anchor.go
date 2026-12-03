package local

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
)

const msgDetached = "The local directory was unmounted or replaced on the server. Open it again."

var errDetached = fault.New(fault.SourceUnavailable, msgDetached)

// anchored checks, before a change is made, that the configured path
// still leads to the directory this backend holds open and that the
// marker is still in it. The open root stays pinned when the mount under
// the path goes away (umount -l) or another file system is mounted over
// it, so without this check an upload would succeed into a file system
// nobody sees any more. A source that lost its path is closed: every
// later call fails, the registry drops it (Done), and opening it again
// checks the path from the start.
func (b *Backend) anchored(ctx context.Context) error {
	if b.isClosed() {
		return errClosed
	}
	st, err := call(ctx, b.src.lim, func() (State, error) { return b.src.anchor(b.root, b.rootID), nil }, nil)
	if err != nil {
		return mapErr(err)
	}
	if st == StateReady {
		return nil
	}
	b.lose(st)
	return errDetached
}

// inside checks that the open directory d still lies in the source: the
// folder of an upload may have been moved out of it, by another process,
// while the content was written.
func (b *Backend) inside(ctx context.Context, d *os.File) error {
	err := do(ctx, b.src.lim, func() error { return b.set.confine(fd(d), b.rootID) })
	if errors.Is(err, errMoved) {
		return errChanged
	}
	return mapErr(err)
}

// anchor compares the configured path with the open root id and looks
// for the marker in the open root. It returns StateReady when both hold,
// otherwise the state an open would roughly find now (StateUnknown when
// another directory with a marker is at the path).
func (s *Source) anchor(root *os.Root, id ident) State {
	var st unix.Stat_t
	if err := unix.Stat(s.Def.Path, &st); err != nil {
		if errors.Is(err, unix.EACCES) {
			return StateNoAccess
		}
		return StateMissing
	}
	if identOf(&st) != id {
		// Informational only: the next open checks that directory itself.
		if s.Def.Marker != "" {
			if _, err := os.Lstat(filepath.Join(s.Def.Path, s.Def.Marker)); err != nil {
				return StateMarkerMissing
			}
		}
		return StateUnknown
	}
	if s.Def.Marker == "" {
		return StateReady
	}
	info, err := root.Lstat(s.Def.Marker)
	if err != nil || !info.Mode().IsRegular() {
		return StateMarkerMissing
	}
	return StateReady
}

// lose closes a backend whose path no longer leads to its root and
// records what was found.
func (b *Backend) lose(st State) {
	if st != StateUnknown {
		b.src.record(st)
	}
	b.lostOnce.Do(func() { close(b.lost) })
	_ = b.Close()
}

// Done is closed when the source lost its directory (anchored); the
// registry then frees the entry and its quota.
func (b *Backend) Done() <-chan struct{} { return b.lost }
