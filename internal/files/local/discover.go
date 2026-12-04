package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
)

// Bounds of the discovery scan. A source that contains WebSSH's own data
// is refused as a whole: inside it, a folder above DATA_DIR could be
// renamed or locked, and the next start would find an empty data
// directory. The scan goes breadth first, so the usual shape, an
// application folder two or three levels down (appdata/webssh), is found
// early. It has no depth limit: links are not followed, and the folder
// and time budgets bound it, a loop of bind mounts included. Tests lower
// the bounds.
var (
	// scanMaxDirs bounds the folders searched, and the queue with them. A
	// source with a few git checkouts, node_modules folders or a photo
	// archive stays well below it.
	scanMaxDirs = 100000
	// scanTimeout stays below statusBudget, so the administration page
	// and the probe after the start see the outcome of a scan they
	// started.
	scanTimeout = 15 * time.Second
	// rescanAfter is how long an incomplete outcome is kept before an
	// open or the administration page searches again. A scan can fall
	// short for a while (a disk of the Unraid array spinning up, a
	// network mount that hangs); one that is incomplete on purpose (a
	// user made too many folders) is not repeated more often.
	rescanAfter = 10 * time.Minute
	scanNow     = time.Now
	// openScanRoot opens the root for a scan; tests hold it.
	openScanRoot = func(o opened) (*os.File, error) {
		return o.root.OpenFile(".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	}
)

// whyShutdown is the reason of a scan ended by Service.Close; it is not
// logged.
const whyShutdown = "shutting down"

// scanOutcome is the result of a discovery scan.
type scanOutcome uint8

const (
	scanClean      scanOutcome = iota + 1 // nothing of WebSSH's data within the bounds, all searched
	scanFound                             // WebSSH's data is below the root
	scanIncomplete                        // not all searched: folders cannot be renamed, removed or changed
)

// scan is the discovery scan of one root directory. The outcome fields
// are set under Source.scanMu before done is closed.
type scan struct {
	root     ident
	done     chan struct{}
	result   scanOutcome
	where    string // the folder of WebSSH's data (scanFound) or why the search is incomplete
	finished time.Time
	mounts   mounts // the mount table when the scan started
	stale    bool   // the mount table changed since: search again
}

var (
	errContainsData = errors.New("the directory contains WebSSH's own data")
	errStillChecked = fault.New(fault.SourceUnavailable, msgChecking)
)

// screen waits for the discovery scan of the open root o, starting it
// when none holds, and fails when the source contains WebSSH's own data.
// A clean or found outcome is kept for the life of the process: DATA_DIR
// does not move while WebSSH runs, and a folder that appears later is
// still refused on each access. Waiting instead of opening at once means
// no session works in a source before its outcome is known; the wait is
// bounded by scanTimeout.
func (s *Source) screen(ctx context.Context, o opened) (scanOutcome, error) {
	sc, err := s.scanOf(ctx, o)
	if err != nil {
		return 0, err
	}
	select {
	case <-sc.done:
	case <-ctx.Done():
		return 0, errStillChecked
	}
	if sc.result == scanFound {
		return 0, &openError{StateBlocked, errContainsData}
	}
	return sc.result, nil
}

// scanOf returns the scan of the root o, starting one when none holds.
// The root is opened for the scan outside the lock: a hanging mount does
// not hold up the opens of other roots behind it.
func (s *Source) scanOf(ctx context.Context, o opened) (*scan, error) {
	s.scanMu.Lock()
	sc := s.holding(o.id)
	s.scanMu.Unlock()
	if sc != nil {
		return sc, nil
	}
	dir, err := call(ctx, s.lim, func() (*os.File, error) { return openScanRoot(o) }, func(f *os.File) { _ = f.Close() })
	if err != nil {
		return nil, err
	}
	s.scanMu.Lock()
	if sc := s.holding(o.id); sc != nil {
		s.scanMu.Unlock()
		cleanup(s.lim, dir.Close)
		return sc, nil
	}
	sc = &scan{root: o.id, done: make(chan struct{})}
	s.scan = sc
	s.scanMu.Unlock()
	if !s.group().start(func(life context.Context) { s.runScan(life, sc, dir, o.set) }) {
		cleanup(s.lim, dir.Close)
		s.settle(sc, scanIncomplete, whyShutdown, mounts{})
	}
	return sc, nil
}

// holding returns the scan of root that runs or whose outcome still
// holds; scanMu is held.
func (s *Source) holding(root ident) *scan {
	sc := s.scan
	if sc == nil || sc.root != root || sc.stale {
		return nil
	}
	if sc.finished.IsZero() || sc.result != scanIncomplete || scanNow().Sub(sc.finished) < rescanAfter {
		return sc
	}
	return nil
}

// folderChanges refuses a rename, removal or change of a folder of the
// root unless the last finished scan searched it completely, found
// nothing, and the mount table is still the one it searched under. A
// folder mounted since (an alias of DATA_DIR) may not have been seen: the
// scan becomes stale and the next open searches again.
func (s *Source) folderChanges(root ident) error {
	now := currentMounts()
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	sc := s.settled
	switch {
	case sc == nil || sc.root != root || sc.result != scanClean:
		return errUnverified
	case !sc.mounts.same(now):
		sc.stale = true
		return errMountsChanged
	}
	return nil
}

// blocked reports whether a scan found WebSSH's data below root. An open
// backend of that root stops at once (Backend.isClosed).
func (s *Source) blocked(root ident) bool {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	return s.found[root]
}

// runScan searches the root and records the outcome. done is closed in
// every case, a panic included, which leaves the outcome incomplete. A
// scan ended by Service.Close records whyShutdown.
func (s *Source) runScan(life context.Context, sc *scan, dir *os.File, set *protectedSet) {
	result, where, m := scanIncomplete, "internal error", mounts{}
	defer func() {
		if p := recover(); p != nil {
			s.log().Error("local source scan failed", "source", s.Def.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
		s.settle(sc, result, where, m)
	}()
	ctx, cancel := context.WithTimeout(life, scanTimeout)
	defer cancel()
	defer cleanup(s.lim, dir.Close)
	m = currentMounts()
	result, where = s.discover(ctx, dir, set)
	if result == scanIncomplete && life.Err() != nil {
		where = whyShutdown
	}
}

// settle records the outcome, logs it and releases the waiting opens by
// closing done, which it always does.
func (s *Source) settle(sc *scan, result scanOutcome, where string, m mounts) {
	s.scanMu.Lock()
	sc.result, sc.where, sc.finished, sc.mounts = result, where, scanNow(), m
	s.settled = sc
	if result == scanFound {
		if s.found == nil {
			s.found = map[ident]bool{}
		}
		s.found[sc.root] = true
	}
	s.scanMu.Unlock()
	switch {
	case result == scanFound:
		s.log().Warn("local source blocked: it contains WebSSH's own data; share a narrower directory",
			"source", s.Def.ID, "found", where)
	case result == scanIncomplete && where != whyShutdown:
		s.log().Warn("local source not checked completely: folders in it cannot be renamed, removed or changed; "+
			"share a narrower directory", "source", s.Def.ID, "reason", where)
	}
	close(sc.done)
}

func (s *Source) log() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return slog.Default()
}

// discover searches the folders below root, breadth first and without
// following links, for a protected tree (by ident) or the instance
// marker. System directories are not entered. A folder that cannot be
// read and a bound that is reached make the outcome incomplete; the first
// reason is kept.
func (s *Source) discover(ctx context.Context, root *os.File, set *protectedSet) (scanOutcome, string) {
	queue := []string{"."}
	reason := ""
	short := func(why string) {
		if reason == "" {
			reason = why
		}
	}
	for searched := 0; len(queue) > 0; searched++ {
		rel := queue[0]
		queue = queue[1:]
		if ctx.Err() != nil {
			return scanIncomplete, "time limit"
		}
		if searched == scanMaxDirs {
			return scanIncomplete, "folder limit"
		}
		res, err := call(ctx, s.lim, func() (dirScan, error) { return scanDir(fd(root), rel, set) }, nil)
		switch {
		case ctx.Err() != nil || fault.CodeOf(err) == fault.FileTimeout:
			return scanIncomplete, "time limit"
		case res.protected:
			return scanFound, rel
		case err != nil:
			short("unreadable folder " + rel)
		case res.truncated:
			short("folder limit in " + rel)
		}
		for _, name := range res.dirs {
			if len(queue) >= scanMaxDirs {
				short("folder limit")
				break
			}
			child := name
			if rel != "." {
				child = rel + "/" + name
			}
			queue = append(queue, child)
		}
	}
	if reason != "" {
		return scanIncomplete, reason
	}
	return scanClean, ""
}

// dirScan is what scanDir found in one folder.
type dirScan struct {
	protected bool
	dirs      []string
	truncated bool // more subfolders than the scan may visit
}

// scanDir opens rel below root one name at a time without following a
// link, and reports whether it is protected or else its subfolders. Any
// error on the marker but its absence is returned: the folder could not
// be searched.
func scanDir(root int, rel string, set *protectedSet) (dirScan, error) {
	n, err := unix.Openat(root, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return dirScan{}, err
	}
	for name := range strings.SplitSeq(rel, "/") {
		if name == "." {
			continue
		}
		next, err := unix.Openat(n, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(n)
		if err != nil {
			return dirScan{}, err
		}
		n = next
	}
	f := os.NewFile(uintptr(n), rel) // #nosec G115 -- a descriptor from openat is not negative
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(n, &st); err != nil {
		return dirScan{}, err
	}
	id := identOf(&st)
	if set.trees[id] {
		return dirScan{protected: true}, nil
	}
	if set.inside[id] {
		return dirScan{}, nil // a system directory: not entered
	}
	if marked, err := set.instanceAt(n); err != nil || marked {
		return dirScan{protected: marked}, err
	}
	dirs, truncated, err := subfolders(f.ReadDir)
	return dirScan{dirs: dirs, truncated: truncated}, err
}

// subfolders collects the names of the folders read reports, in batches,
// up to one more than scanMaxDirs. An error of read is returned with the
// names read before it.
func subfolders(read func(int) ([]fs.DirEntry, error)) (dirs []string, truncated bool, err error) {
	for {
		entries, err := read(1024)
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, e.Name())
			}
		}
		switch {
		case errors.Is(err, io.EOF):
			return dirs, false, nil
		case err != nil:
			return dirs, false, err
		case len(dirs) > scanMaxDirs:
			return dirs, true, nil
		case len(entries) == 0:
			return dirs, false, nil
		}
	}
}
