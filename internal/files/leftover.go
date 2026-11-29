package files

import (
	"path"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Temporary files of a write (WriteOptions) are named
// ".webssh-<purpose>-<24 hex>.tmp" on SFTP and
// ".<name>.webssh-<purpose>-<24 hex>.tmp" on SMB, with the purpose
// "write" (uploads, copies, new files) or "tmp" (SFTP editor saves). The
// recovery files of an SMB editor save (".bak") never match: the user is
// told about them and decides.
var tempName = regexp.MustCompile(`^\.(?:.+\.)?webssh-(?:write|tmp)-[0-9a-f]{24}\.tmp$`)

// isRegular reports whether e is a regular file by its type bits: a
// FIFO, socket or device with the name of a temporary file is never one.
func isRegular(e Entry) bool { return e.Mode&0o170000 == 0o100000 && !e.IsDir && !e.IsSymlink }

// IsTempName reports whether name is the name of a temporary file of a
// write.
func IsTempName(name string) bool { return tempName.MatchString(name) }

// StaleTempAge is how long a temporary file must have been left unchanged
// before a directory listing removes it. A running write changes its file
// with every chunk and gives up long before; the wait leaves room for
// another WebSSH process writing to the same server and for the files an
// uncertain rename keeps (OUTCOME_UNKNOWN), which the user may still
// want to look at.
const StaleTempAge = 24 * time.Hour

// LeftoverReporter is implemented by backends that may be unable to delete
// a temporary file of a failed or interrupted write, because the
// connection was gone. Leftovers is asked once the backend is closed; the
// registry deletes the files on the next source of the same user and
// target.
type LeftoverReporter interface {
	Leftovers() []string
}

// maxLeftovers bounds the paths one backend or one target keeps.
const maxLeftovers = 64

// LeftoverSet is the set of temporary files a backend still owns: written
// right now, or not deleted after a failure. It keeps at most
// maxLeftovers paths; beyond that the listing sweep finds them.
type LeftoverSet struct {
	mu    sync.Mutex
	paths []string
}

// Add records p.
func (s *LeftoverSet) Add(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.paths) < maxLeftovers && !slices.Contains(s.paths, p) {
		s.paths = append(s.paths, p)
	}
}

// Remove forgets p.
func (s *LeftoverSet) Remove(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.Index(s.paths, p); i >= 0 {
		s.paths = slices.Delete(s.paths, i, i+1)
	}
}

// List returns the recorded paths.
func (s *LeftoverSet) List() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.paths)
}

// staleTemps returns the paths of temporary files among entries that were
// left unchanged for StaleTempAge, at most maxLeftovers.
func staleTemps(entries []Entry, now time.Time) []string {
	var out []string
	for _, e := range entries {
		if len(out) == maxLeftovers {
			break
		}
		if !isRegular(e) || e.ModTime.IsZero() || now.Sub(e.ModTime) < StaleTempAge || !IsTempName(path.Base(e.Path)) {
			continue
		}
		out = append(out, e.Path)
	}
	return out
}
