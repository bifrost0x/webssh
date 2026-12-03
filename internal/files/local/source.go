package local

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// State is the condition of a source as the last open or probe found it.
type State string

const (
	StateUnknown       State = "unknown"        // not opened since the start
	StateReady         State = "ready"          // open, marker present, not blocked
	StateMissing       State = "missing"        // the directory does not exist or is not a directory
	StateNoAccess      State = "no_access"      // the process may not open the directory
	StateMarkerMissing State = "marker_missing" // the marker file is absent: mount missing?
	StateBlocked       State = "blocked"        // overlaps a protected directory
	StateNotResponding State = "not_responding" // calls hang (network mount)
	StateError         State = "error"          // another failure, see the server log
)

// Source is one configured local source and its limits, shared by every
// session that opens it.
type Source struct {
	Def   Definition
	guard *guard
	lim   *limiter

	mu      sync.Mutex
	state   State
	checked time.Time
}

// NewSource prepares a definition; nothing is opened yet.
func NewSource(d Definition, p Protected) *Source {
	return &Source{Def: d, guard: newGuard(p), lim: newLimiter(d.MaxOperations, d.OperationTimeout), state: StateUnknown}
}

// Status is what the administration page shows about a source.
type Status struct {
	ID, Name, Path string
	ReadOnly       bool
	Marker         string
	State          State
	Checked        time.Time
	Stuck          int64 // calls still hanging in the kernel
}

// Status reports the last known state.
func (s *Source) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state
	stuck := s.lim.stuck.Load()
	if stuck > 0 {
		st = StateNotResponding
	}
	return Status{ID: s.Def.ID, Name: s.Def.Name, Path: s.Def.Path, ReadOnly: s.Def.ReadOnly, Marker: s.Def.Marker,
		State: st, Checked: s.checked, Stuck: stuck}
}

func (s *Source) record(st State) {
	s.mu.Lock()
	s.state, s.checked = st, time.Now()
	s.mu.Unlock()
}

// openError is the failure of an open with the state it leaves.
type openError struct {
	state State
	err   error
}

func (e *openError) Error() string { return string(e.state) + ": " + e.err.Error() }
func (e *openError) Unwrap() error { return e.err }

var errUnavailable = fault.New(fault.SourceUnavailable, "")

// opened is a root that passed the checks, with what the backend keeps
// comparing against.
type opened struct {
	root *os.Root
	set  *protectedSet
	id   ident // the root directory
}

// openRoot opens the directory and checks it in this order, on the
// directory actually held open: first the directory is opened (os.Root
// pins it), then the protected directories are compared by device and
// inode, then the marker is looked for inside the pinned directory. A
// mount that appears or disappears after the open does not change what
// the open root refers to.
func (s *Source) openRoot(ctx context.Context) (opened, error) {
	o, err := call(ctx, s.lim, func() (opened, error) {
		root, err := os.OpenRoot(s.Def.Path)
		if errors.Is(err, fs.ErrPermission) {
			return opened{}, &openError{StateNoAccess, err}
		}
		if err != nil {
			return opened{}, &openError{StateMissing, err}
		}
		o, err := s.verify(root)
		if err != nil {
			_ = root.Close()
			return opened{}, err
		}
		return o, nil
	}, func(o opened) { _ = o.root.Close() })
	switch oe := (*openError)(nil); {
	case err == nil:
		s.record(StateReady)
		return o, nil
	case errors.As(err, &oe):
		s.record(oe.state)
		return opened{}, fault.Wrap(fault.SourceUnavailable, err, "")
	case fault.CodeOf(err) == fault.FileTimeout:
		s.record(StateNotResponding)
		return opened{}, fault.Wrap(fault.SourceUnavailable, err, msgNotResponding)
	case fault.CodeOf(err) == fault.FileCancelled:
		return opened{}, err
	}
	s.record(StateError)
	return opened{}, fault.Wrap(fault.SourceUnavailable, err, "")
}

func (s *Source) verify(root *os.Root) (opened, error) {
	dir, err := root.OpenFile(".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return opened{}, &openError{StateMissing, err}
	}
	defer dir.Close()
	set, err := s.guard.current()
	if err != nil {
		return opened{}, &openError{StateError, err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd(dir), &st); err != nil {
		return opened{}, &openError{StateError, err}
	}
	if err := set.checkRoot(fd(dir)); err != nil {
		if errors.Is(err, errBlocked) {
			return opened{}, &openError{StateBlocked, err}
		}
		return opened{}, &openError{StateError, err}
	}
	o := opened{root: root, set: set, id: identOf(&st)}
	if s.Def.Marker == "" {
		return o, nil
	}
	info, err := root.Lstat(s.Def.Marker)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return opened{}, &openError{StateMarkerMissing, err}
		}
		return opened{}, &openError{StateError, err}
	}
	if !info.Mode().IsRegular() {
		return opened{}, &openError{StateMarkerMissing, errors.New("the marker is not a regular file")}
	}
	return o, nil
}

// Probe opens and checks the source once for the administration page.
func (s *Source) Probe(ctx context.Context) Status {
	if o, err := s.openRoot(ctx); err == nil {
		_ = o.root.Close()
	}
	return s.Status()
}

// Open opens the source as a file backend.
func (s *Source) Open(ctx context.Context) (*Backend, error) {
	o, err := s.openRoot(ctx)
	if err != nil {
		return nil, err
	}
	return newBackend(s, o), nil
}

// Descriptor is the public description of an open local source: the
// configured name, never the path.
func (s *Source) Descriptor() files.Descriptor {
	return files.Descriptor{Kind: files.KindLocal, Label: "Local: " + s.Def.Name, Protocol: "Local", Target: "local:" + s.Def.ID}
}
