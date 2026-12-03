package local

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ident is a directory by device and inode. A bind mount shows the same
// directory under another path with the same ident, so comparing idents
// finds an alias that comparing paths misses.
type ident struct{ dev, ino uint64 }

func identOf(st *unix.Stat_t) ident { return ident{dev: st.Dev, ino: st.Ino} }

// Protected names the directories a local source must never reach. The
// check runs on every open of a source, on the directory the source
// actually holds open.
type Protected struct {
	// Trees are the directories of WebSSH's own state (DATA_DIR,
	// BACKUP_TEMP_DIR): a source may neither be one of them, lie inside
	// one, nor contain one. Their subdirectories are compared by ident
	// too, so a bind mount of a part of DATA_DIR is found.
	Trees []string
	// System are directories a source may neither be nor lie inside.
	System []string
	// Exact are directories a source may not be.
	Exact []string
}

// DefaultSystem and DefaultExact are the system directories of every
// installation.
var (
	DefaultSystem = []string{"/proc", "/sys", "/dev", "/etc", "/boot"}
	DefaultExact  = []string{"/", "/run"}
)

// maxProtectedEntries bounds the scan of a protected tree. DATA_DIR holds
// a database, keys and a few folders; far more means a wrong DATA_DIR,
// and the check fails closed.
const maxProtectedEntries = 100000

// maxAncestors bounds the walk to the file system root.
const maxAncestors = 4096

var errBlocked = errors.New("the directory is or overlaps a directory WebSSH protects")

// check fails when the directory open as fd is, lies in or contains a
// protected directory. A protected directory that does not exist is
// skipped, except for the first tree (DATA_DIR), whose absence is an
// error: then nothing can be compared.
func (p Protected) check(fd int) error {
	chain, err := ancestors(fd)
	if err != nil {
		return err
	}
	inside := map[ident]bool{}
	contains := map[ident]bool{}
	for i, tree := range p.Trees {
		real, err := filepath.EvalSymlinks(tree)
		if err == nil {
			tree = real
		}
		dirs, err := treeIdents(tree)
		if err != nil {
			if i > 0 && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return fmt.Errorf("protected directory %d: %w", i+1, err)
		}
		for id := range dirs {
			inside[id] = true
		}
		up, err := pathAncestors(tree)
		if err != nil {
			return fmt.Errorf("protected directory %d: %w", i+1, err)
		}
		for _, id := range up {
			contains[id] = true
		}
	}
	for _, dir := range p.System {
		if id, ok := statIdent(dir); ok {
			inside[id] = true
		}
	}
	for _, dir := range p.Exact {
		if id, ok := statIdent(dir); ok {
			contains[id] = true
		}
	}
	if contains[chain[0]] {
		return errBlocked
	}
	for _, id := range chain {
		if inside[id] {
			return errBlocked
		}
	}
	return nil
}

func statIdent(path string) (ident, bool) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return ident{}, false
	}
	return identOf(&st), true
}

// ancestors returns the ident of the directory fd and of every directory
// above it, up to the root of the mount namespace.
func ancestors(fd int) ([]ident, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	chain := []ident{identOf(&st)}
	cur := fd
	defer func() {
		if cur != fd {
			_ = unix.Close(cur)
		}
	}()
	for range maxAncestors {
		up, err := unix.Openat(cur, "..", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		if cur != fd {
			_ = unix.Close(cur)
		}
		cur = up
		if err := unix.Fstat(cur, &st); err != nil {
			return nil, err
		}
		id := identOf(&st)
		if id == chain[len(chain)-1] {
			return chain, nil
		}
		chain = append(chain, id)
	}
	return nil, errors.New("directory nesting too deep")
}

func pathAncestors(path string) ([]ident, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)
	return ancestors(fd)
}

// treeIdents returns the idents of path and of every directory below it,
// without following links.
func treeIdents(path string) (map[ident]bool, error) {
	out := map[ident]bool{}
	n := 0
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			var st unix.Stat_t
			if unix.Lstat(p, &st) == nil {
				out[identOf(&st)] = true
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
		if n++; n > maxProtectedEntries {
			return errors.New("protected directory has too many entries")
		}
		return nil
	})
	return out, err
}
