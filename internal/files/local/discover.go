package local

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"slices"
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
	// scanPartial: all searched but folders the process cannot read. Only
	// those, the folders above them (scan.hidden) and the unsearched
	// folders below them (scan.unread) can hide DATA_DIR, so only they
	// cannot be renamed, removed or changed.
	scanPartial
)

// Reasons of a search that is not complete, as the administration page
// shows them.
const (
	reasonTime     = "time_limit"
	reasonFolders  = "folder_limit"
	reasonUnread   = "unreadable_folders"
	reasonInternal = "internal_error"
)

// maxUnreadFolders bounds the folders a partial outcome records; a source
// with more counts as not searched at all.
var maxUnreadFolders = 256

// scan is the discovery scan of one root directory. The outcome fields
// are set under Source.scanMu before done is closed.
type scan struct {
	root     ident
	done     chan struct{}
	result   scanOutcome
	report   scanReport
	hidden   map[ident]bool // scanPartial: the unread folders and the folders above them
	unread   map[ident]bool // scanPartial: the unread folders; nothing below them was searched
	finished time.Time
	mounts   mounts // the mount table when the scan started
	stale    bool   // the mount table changed since: search again
}

// scanReport tells what a scan found or why it is not complete.
type scanReport struct {
	where  string   // what is logged: the folder of WebSSH's data, or why the search is incomplete
	reason string   // the reason code of a search that is not complete
	unread []string // the folders that could not be read, when nothing else was left out
}

var (
	errContainsData = errors.New("the directory contains WebSSH's own data")
	errStillChecked = refusal(fault.SourceUnavailable, msgChecking, "local_checking")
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
		s.settle(sc, scanIncomplete, scanReport{where: whyShutdown, reason: reasonInternal}, mounts{}, nil, nil)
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
	if sc.finished.IsZero() || sc.result == scanClean || sc.result == scanFound || scanNow().Sub(sc.finished) < rescanAfter {
		return sc
	}
	return nil
}

// folderChanges refuses a rename, removal or change of the folder target
// of the root unless the last finished scan found nothing, searched the
// folder and everything below it, and the mount table is still the one
// it searched under. A partial scan left out the folders it could not
// read and everything below them: those, the folders above them and the
// folders below them may hold DATA_DIR. above lists the folders between
// target and root (Source.chain); walked tells whether it was taken. A
// folder mounted since (an alias of DATA_DIR) may not have been seen: the
// scan becomes stale and the next open searches again.
func (s *Source) folderChanges(root, target ident, above []ident, walked bool) error {
	now := currentMounts()
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	sc := s.settled
	switch {
	case sc == nil || sc.root != root || (sc.result != scanClean && sc.result != scanPartial):
		return errUnverified
	case !sc.mounts.same(now):
		sc.stale = true
		return errMountsChanged
	case sc.hidden[target]:
		return errHidesUnread
	case len(sc.unread) > 0 && !walked:
		// A partial scan settled after the caller looked.
		return errUnverified
	}
	for _, id := range above {
		if sc.unread[id] {
			return errBelowUnread
		}
	}
	return nil
}

// belowUnread refuses when one of the folders is one the last scan could
// not read.
func (s *Source) belowUnread(folders []ident) error {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	for _, id := range folders {
		if s.settled != nil && s.settled.unread[id] {
			return errBelowUnread
		}
	}
	return nil
}

// partlyChecked reports whether the last scan left out unread folders,
// so a change must look at the folders above its target.
func (s *Source) partlyChecked() bool {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	return s.settled != nil && len(s.settled.unread) > 0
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
	result, rep, m := scanIncomplete, scanReport{where: "internal error", reason: reasonInternal}, mounts{}
	var hidden, unread map[ident]bool
	defer func() {
		if p := recover(); p != nil {
			s.log().Error("local source scan failed", "source", s.Def.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
		s.settle(sc, result, rep, m, hidden, unread)
	}()
	ctx, cancel := context.WithTimeout(life, scanTimeout)
	defer cancel()
	defer cleanup(s.lim, dir.Close)
	m = currentMounts()
	// life ends before the context derived from it: a scan that sees the
	// shutdown here does not search at all.
	if life.Err() != nil {
		rep.where = whyShutdown
		return
	}
	result, rep = s.discover(ctx, dir, set)
	// An unread root leaves nothing searched.
	if result == scanIncomplete && len(rep.unread) > 0 && !slices.Contains(rep.unread, ".") {
		var err error
		if hidden, unread, err = s.hiddenBy(ctx, dir, rep.unread); err == nil {
			result = scanPartial
		} else if ctx.Err() != nil {
			rep.reason = reasonTime
		}
	}
	if result == scanIncomplete && life.Err() != nil {
		rep.where = whyShutdown
	}
}

// settle records the outcome, logs it and releases the waiting opens by
// closing done, which it always does.
func (s *Source) settle(sc *scan, result scanOutcome, rep scanReport, m mounts, hidden, unread map[ident]bool) {
	where := rep.where
	s.scanMu.Lock()
	sc.result, sc.report, sc.hidden, sc.unread, sc.finished, sc.mounts = result, rep, hidden, unread, scanNow(), m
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
	case result == scanPartial:
		s.log().Warn("local source checked except folders WebSSH cannot read: those, the folders above them and "+
			"the folders below them cannot be renamed, removed or changed", "source", s.Def.ID, "reason", where, "folders", len(rep.unread))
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
// marker. System directories are not entered. A bound that is reached
// makes the outcome incomplete; so does a folder that cannot be read,
// which the report lists while it is the only reason and they are few.
func (s *Source) discover(ctx context.Context, root *os.File, set *protectedSet) (scanOutcome, scanReport) {
	queue := []string{"."}
	var limit scanReport
	var unread []string
	for searched := 0; len(queue) > 0; searched++ {
		rel := queue[0]
		queue = queue[1:]
		if ctx.Err() != nil {
			return scanIncomplete, scanReport{where: "time limit", reason: reasonTime}
		}
		if searched == scanMaxDirs {
			return scanIncomplete, scanReport{where: "folder limit", reason: reasonFolders}
		}
		res, err := call(ctx, s.lim, func() (dirScan, error) { return scanDir(fd(root), rel, set) }, nil)
		switch {
		case ctx.Err() != nil || fault.CodeOf(err) == fault.FileTimeout:
			return scanIncomplete, scanReport{where: "time limit", reason: reasonTime}
		case res.protected:
			return scanFound, scanReport{where: rel}
		case err != nil:
			unread = append(unread, rel)
		case res.truncated && limit.reason == "":
			limit = scanReport{where: "folder limit in " + rel, reason: reasonFolders}
		}
		for _, name := range res.dirs {
			if len(queue) >= scanMaxDirs {
				if limit.reason == "" {
					limit = scanReport{where: "folder limit", reason: reasonFolders}
				}
				break
			}
			child := name
			if rel != "." {
				child = rel + "/" + name
			}
			queue = append(queue, child)
		}
	}
	switch {
	case limit.reason != "":
		return scanIncomplete, limit
	case len(unread) > maxUnreadFolders:
		return scanIncomplete, scanReport{where: "unreadable folder " + unread[0], reason: reasonUnread}
	case len(unread) > 0:
		return scanIncomplete, scanReport{where: "unreadable folder " + unread[0], reason: reasonUnread, unread: unread}
	}
	return scanClean, scanReport{}
}
