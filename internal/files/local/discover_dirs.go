package local

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// hiddenBy returns the idents of the unread folders and of every folder
// between them and root, which itself cannot be renamed, and the idents
// of the unread folders alone. A folder the process cannot read can still
// be opened as a path. Any error leaves the source not searched.
func (s *Source) hiddenBy(ctx context.Context, root *os.File, unread []string) (hidden, folders map[ident]bool, err error) {
	hidden, folders = map[ident]bool{}, map[ident]bool{}
	for _, rel := range unread {
		ids, err := call(ctx, s.lim, func() ([]ident, error) { return pathIdents(fd(root), rel) }, nil)
		if err != nil {
			return nil, nil, err
		}
		if len(ids) == 0 {
			return nil, nil, errors.New("unread folder without a path")
		}
		for _, id := range ids {
			hidden[id] = true
		}
		folders[ids[len(ids)-1]] = true
	}
	return hidden, folders, nil
}

// maxChain bounds the walk of chain; a deeper path than any a source can
// hold (files.MaxPathBytes) means the walk went wrong.
const maxChain = 4096

// chain returns the idents of dir and of every folder above it up to
// root, root excluded, by walking "..". It fails when it reaches the top
// of the file system without meeting root.
func chain(dir int, root ident) ([]ident, error) {
	n, err := unix.Openat(dir, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var ids []ident
	for range maxChain {
		var st unix.Stat_t
		if err := unix.Fstat(n, &st); err != nil {
			_ = unix.Close(n)
			return nil, err
		}
		id := identOf(&st)
		if id == root {
			_ = unix.Close(n)
			return ids, nil
		}
		if len(ids) > 0 && ids[len(ids)-1] == id {
			break // ".." of the top is itself
		}
		ids = append(ids, id)
		up, err := unix.Openat(n, "..", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		_ = unix.Close(n)
		if err != nil {
			return nil, err
		}
		n = up
	}
	_ = unix.Close(n)
	return nil, errChanged
}

// pathIdents opens rel below root one name at a time as a path, without
// following a link, and returns the ident of every folder on the way,
// rel included and root excluded.
func pathIdents(root int, rel string) ([]ident, error) {
	n, err := unix.Openat(root, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(n) }()
	var ids []ident
	for name := range strings.SplitSeq(rel, "/") {
		if name == "." {
			continue
		}
		next, err := unix.Openat(n, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		_ = unix.Close(n)
		n = next
		var st unix.Stat_t
		if err := unix.Fstat(n, &st); err != nil {
			return nil, err
		}
		ids = append(ids, identOf(&st))
	}
	return ids, nil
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
