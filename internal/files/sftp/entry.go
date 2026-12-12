package sftp

import (
	"time"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/files"
)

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
