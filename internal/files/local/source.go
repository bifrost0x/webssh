package local

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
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
	// StateUnverified is open, but the discovery scan could not search
	// it completely: folders in it cannot be renamed, removed or changed.
	StateUnverified State = "unverified"
	// StatePartial is open, and the discovery scan searched everything
	// but folders the process cannot read: those and the folders above
	// them cannot be renamed, removed or changed.
	StatePartial State = "partly_checked"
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
	mountRO bool // the last open found the file system mounted read-only

	scanMu  sync.Mutex
	scan    *scan          // the latest discovery scan of the root (discover.go)
	settled *scan          // the latest finished one
	found   map[ident]bool // roots a scan found WebSSH's data below
	logger  *slog.Logger   // set by Service.Register; nil logs to slog.Default
	// scans runs the scans and ends them when the service closes.
	// NewService sets it; a source of its own uses its own.
	scans *scanGroup
}

// group returns the group the scans of the source run in.
func (s *Source) group() *scanGroup {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	if s.scans == nil {
		s.scans = newScanGroup()
	}
	return s.scans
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
	// MountedReadOnly is a read-write source on a file system mounted
	// read-only (a ":ro" bind, ReadOnlyPaths=): it can only be read.
	MountedReadOnly bool
	// Reason says why the scan of an unverified or partly checked source
	// is incomplete (reasonTime and the others); Folder names the first
	// folder it could not read.
	Reason, Folder string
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
	reason, folder := s.note(st)
	return Status{ID: s.Def.ID, Name: s.Def.Name, Path: s.Def.Path, ReadOnly: s.Def.ReadOnly, Marker: s.Def.Marker,
		State: st, Checked: s.checked, Stuck: stuck, MountedReadOnly: !s.Def.ReadOnly && st.usable() && s.mountRO,
		Reason: reason, Folder: folder}
}

// usable reports a state in which the source opens.
func (st State) usable() bool { return st == StateReady || st == StateUnverified || st == StatePartial }

// note is why an unverified or partly checked source was not searched
// completely, and the first folder it could not read.
func (s *Source) note(st State) (reason, folder string) {
	if st != StateUnverified && st != StatePartial {
		return "", ""
	}
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	if s.settled == nil {
		return "", ""
	}
	if r := s.settled.report; r.reason == reasonUnread && len(r.unread) > 0 {
		return r.reason, r.unread[0]
	}
	return s.settled.report.reason, ""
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
	ro   bool  // mounted read-only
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
	state := StateReady
	if err == nil {
		var outcome scanOutcome
		if outcome, err = s.screen(ctx, o); err != nil {
			cleanup(s.lim, o.root.Close)
		} else if outcome == scanIncomplete {
			state = StateUnverified
		} else if outcome == scanPartial {
			state = StatePartial
		}
	}
	switch oe := (*openError)(nil); {
	case err == nil:
		s.mu.Lock()
		s.mountRO = o.ro
		s.mu.Unlock()
		s.record(state)
		return o, nil
	case errors.As(err, &oe):
		s.record(oe.state)
		return opened{}, fault.Wrap(fault.SourceUnavailable, err, "")
	case fault.CodeOf(err) == fault.FileTimeout:
		s.record(StateNotResponding)
		return opened{}, fault.Wrap(fault.SourceUnavailable, err, msgNotResponding)
	case fault.CodeOf(err) == fault.FileCancelled, errors.Is(err, errStillChecked):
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
	o := opened{root: root, set: set, id: identOf(&st), ro: mountedReadOnly(fd(dir))}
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
	d := files.Descriptor{Kind: files.KindLocal, Label: "Local: " + s.Def.Name, Protocol: "Local", Target: "local:" + s.Def.ID}
	switch s.Status().State {
	case StateUnverified:
		d.Notice = "local_unverified"
	case StatePartial:
		d.Notice = "local_partly_checked"
	}
	return d
}

// mountedReadOnly reports whether the file system of the open directory
// is mounted read-only; an error counts as writable, the write itself
// then tells.
func mountedReadOnly(dir int) bool {
	var sfs unix.Statfs_t
	return unix.Fstatfs(dir, &sfs) == nil && sfs.Flags&unix.ST_RDONLY != 0
}
