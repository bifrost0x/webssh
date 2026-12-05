package local

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
)

// ident is a directory by device and inode. A bind mount shows the same
// directory under another path with the same ident, so comparing idents
// finds an alias that comparing paths misses.
type ident struct{ dev, ino uint64 }

func identOf(st *unix.Stat_t) ident { return ident{dev: st.Dev, ino: st.Ino} }

// Protected names the directories a local source must never reach. The
// root of a source is checked when it is opened; every directory a source
// enters afterwards is checked too, so a protected directory mounted
// somewhere below the root is refused as well.
type Protected struct {
	// Trees are the directories of WebSSH's own state (DATA_DIR,
	// BACKUP_TEMP_DIR): a source may neither be one of them, lie inside
	// one, contain one, nor enter one. Their subdirectories are compared
	// by ident too, so a bind mount of a part of DATA_DIR is found.
	Trees []string
	// System are directories a source may neither be, lie inside, nor
	// enter.
	System []string
	// Exact are directories a source may not be.
	Exact []string
	// Token is the instance token (WriteInstanceMarker). A directory
	// holding InstanceMarker with it counts as a tree, also where its
	// ident differs (another file system). Empty turns the check off.
	Token []byte
}

// DefaultSystem and DefaultExact are the system directories of every
// installation.
var (
	DefaultSystem = []string{"/proc", "/sys", "/dev", "/etc", "/boot"}
	DefaultExact  = []string{"/", "/run"}
)

// maxProtectedDirs bounds the scan of a protected tree. DATA_DIR holds a
// database, keys and a few folders; far more means a wrong DATA_DIR, and
// the check fails closed.
const maxProtectedDirs = 100000

// maxAncestors bounds the walk to the file system root.
const maxAncestors = 4096

// guardRefresh is how long a scan of the protected directories is used
// before it is repeated. A scan walks every directory of DATA_DIR, so it
// does not run on every open of a source.
const guardRefresh = time.Minute

var (
	errBlocked = errors.New("the directory is or overlaps a directory WebSSH protects")
	errMoved   = errors.New("the directory left the source while it was opened")
	// errProtected answers an access to a protected directory found
	// below the root of a source.
	errProtected = fault.New(fault.FilePermissionDenied, msgProtected)
)

// protectedSet is Protected as idents.
type protectedSet struct {
	// inside may never be entered: the trees, every directory below
	// them, and the system directories.
	inside map[ident]bool
	// above may not be the root of a source and may not be renamed,
	// removed or changed through one: the directories that contain a
	// tree, and the exact directories.
	above map[ident]bool
	// trees are the directories of the trees alone, without the system
	// directories: reaching one means reaching WebSSH's own data.
	trees map[ident]bool
	// token is Protected.Token.
	token []byte
}

// guard keeps the scan of the protected directories that the sources of
// one service share.
type guard struct {
	p  Protected
	mu sync.Mutex
	// set is the last scan, taken at.
	set *protectedSet
	at  time.Time
}

func newGuard(p Protected) *guard { return &guard{p: p} }

// current returns a scan no older than guardRefresh. A failed scan is
// never kept: the next open tries again.
func (g *guard) current() (*protectedSet, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.set != nil && time.Since(g.at) < guardRefresh {
		return g.set, nil
	}
	set, err := g.p.gather()
	if err != nil {
		return nil, err
	}
	g.set, g.at = set, time.Now()
	return set, nil
}

// gather scans the protected directories. A protected directory that does
// not exist is skipped, except for the first tree (DATA_DIR), whose
// absence is an error: then nothing can be compared.
func (p Protected) gather() (*protectedSet, error) {
	set := &protectedSet{inside: map[ident]bool{}, above: map[ident]bool{}, trees: map[ident]bool{}, token: p.Token}
	for i, tree := range p.Trees {
		if real, err := filepath.EvalSymlinks(tree); err == nil {
			tree = real
		}
		dirs, err := treeIdents(tree)
		if err != nil {
			if i > 0 && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("protected directory %d: %w", i+1, err)
		}
		for id := range dirs {
			set.inside[id] = true
			set.trees[id] = true
		}
		up, err := pathAncestors(tree)
		if err != nil {
			return nil, fmt.Errorf("protected directory %d: %w", i+1, err)
		}
		for _, id := range up {
			set.above[id] = true
		}
	}
	for _, dir := range p.System {
		if id, ok := statIdent(dir); ok {
			set.inside[id] = true
		}
	}
	for _, dir := range p.Exact {
		if id, ok := statIdent(dir); ok {
			set.above[id] = true
		}
	}
	return set, nil
}

// checkRoot fails when the directory open as fd, the root of a source,
// is, lies in or contains a protected directory, or is or lies in a
// directory holding the instance marker.
func (s *protectedSet) checkRoot(fd int) error {
	var chain []ident
	marked, markErr := false, error(nil)
	err := walkUp(fd, func(dir int, id ident) bool {
		chain = append(chain, id)
		marked, markErr = s.marked(dir)
		return marked || markErr != nil
	})
	switch {
	case err != nil:
		return err
	case markErr != nil:
		return markErr
	case marked:
		return errBlocked
	}
	if s.above[chain[0]] {
		return errBlocked
	}
	for _, id := range chain {
		if s.inside[id] {
			return errBlocked
		}
	}
	return nil
}

// confine fails when the directory open as fd, reached from the root of
// a source, is or lies in a protected directory: it walks up from fd to
// the root and compares every directory on the way, the root included
// for the instance marker. The way up passes through the directories
// that are really there, the root of a bind mount included, whatever
// links the path took.
func (s *protectedSet) confine(fd int, root ident) error {
	blocked, reached := false, false
	var markErr error
	err := walkUp(fd, func(dir int, id ident) bool {
		reached = id == root
		if !reached && s.inside[id] {
			blocked = true
			return true
		}
		blocked, markErr = s.marked(dir)
		return reached || blocked || markErr != nil
	})
	switch {
	case err != nil:
		return err
	case markErr != nil:
		return markErr
	case blocked:
		return errProtected
	case !reached:
		return errMoved
	}
	return nil
}

// protects reports whether a directory may not be renamed, removed or
// changed through a source.
func (s *protectedSet) protects(st *unix.Stat_t) bool {
	id := identOf(st)
	return isType(st, unix.S_IFDIR) && (s.inside[id] || s.above[id])
}

func statIdent(path string) (ident, bool) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return ident{}, false
	}
	return identOf(&st), true
}

// walkUp calls visit with the descriptor and ident of the directory fd
// and of every directory above it, until visit returns true or the root
// of the mount namespace is reached. A descriptor is valid only during
// its visit.
func walkUp(fd int, visit func(dir int, id ident) bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	last := identOf(&st)
	if visit(fd, last) {
		return nil
	}
	cur := fd
	defer func() {
		if cur != fd {
			_ = unix.Close(cur)
		}
	}()
	for range maxAncestors {
		up, err := unix.Openat(cur, "..", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		if cur != fd {
			_ = unix.Close(cur)
		}
		cur = up
		if err := unix.Fstat(cur, &st); err != nil {
			return err
		}
		id := identOf(&st)
		if id == last {
			return nil
		}
		if visit(cur, id) {
			return nil
		}
		last = id
	}
	return errors.New("directory nesting too deep")
}

func pathAncestors(path string) ([]ident, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)
	var chain []ident
	err = walkUp(fd, func(_ int, id ident) bool { chain = append(chain, id); return false })
	return chain, err
}

// treeIdents returns the idents of path and of every directory below it,
// without following links.
func treeIdents(path string) (map[ident]bool, error) {
	out := map[ident]bool{}
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			var st unix.Stat_t
			if unix.Lstat(p, &st) == nil {
				out[identOf(&st)] = true
			}
			if len(out) > maxProtectedDirs {
				return errors.New("protected directory has too many folders")
			}
		}
		if err != nil {
			if p == path {
				return err
			}
			// An unreadable directory inside the tree: its own ident is
			// recorded, its children cannot be.
			return nil
		}
		return nil
	})
	return out, err
}
