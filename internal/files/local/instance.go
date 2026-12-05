package local

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// InstanceMarker is the file in DATA_DIR (and in the backup directory of
// the installation) that holds the instance token. The guard compares
// directories by device and inode; the same directory seen through
// another file system (a FUSE union such as Unraid's /mnt/user, an
// overlay, a network mount of the same disk) has other numbers. A
// directory that holds this file with the token is WebSSH's own,
// whatever file system shows it.
const InstanceMarker = ".webssh-instance"

// InstanceDir is the folder (keyring.GoDirName) in which DATA_DIR keeps
// its marker: a directory that holds InstanceDir/InstanceMarker with the
// token counts as marked too. The 3.3 migration compares every other
// top-level entry of DATA_DIR at each start, in this release and in
// earlier ones, so a marker there would read as a change of the 3.3 data.
const InstanceDir = "go"

// tokenLen is the length of the token on disk: 32 random bytes in hex.
const tokenLen = 64

// instanceTemp is the name the marker is written under before it is
// renamed into place.
const instanceTemp = InstanceMarker + ".tmp"

var (
	errNotRegular    = errors.New("instance marker is not a regular file")
	errMarkerChanged = errors.New("instance marker changed while it was read")
)

// NewInstanceToken returns a new random token. The start creates one
// each time: a token that someone could read or plant while an older
// release left an alias of DATA_DIR open does not outlive the upgrade.
func NewInstanceToken() []byte {
	raw := make([]byte, tokenLen/2)
	_, _ = rand.Read(raw) // crypto/rand.Read never fails
	return []byte(hex.EncodeToString(raw))
}

// WriteInstanceMarker writes token as InstanceMarker into dir, replacing
// an earlier marker. The content goes to a temporary file (created
// exclusively, mode 0600, without following links), is synced and then
// renamed over the marker; no hard link is needed, so a file system
// without them and an AppArmor profile without the link permission work.
// An object under the marker name that is not a regular file (a link, a
// folder) was not written by WebSSH: it is left alone and the call fails
// with its path.
func WriteInstanceMarker(dir string, token []byte) error {
	d, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	defer unix.Close(d)
	path := dir + "/" + InstanceMarker
	var st unix.Stat_t
	switch err := unix.Fstatat(d, InstanceMarker, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case err == nil && !isType(&st, unix.S_IFREG):
		return fmt.Errorf("%s: %w; remove it, WebSSH creates it again at the start", path, errNotRegular)
	case err != nil && !errors.Is(err, unix.ENOENT):
		return &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if err := writeInstance(d, token); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeInstance(d int, token []byte) error {
	if err := unix.Unlinkat(d, instanceTemp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	n, err := unix.Openat(d, instanceTemp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(n), instanceTemp) // #nosec G115 -- a descriptor from openat is not negative
	_, err = f.Write(token)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// A folder put under the name since the check makes this fail;
		// a link is replaced, never followed.
		err = unix.Renameat(d, instanceTemp, d, InstanceMarker)
	}
	if err != nil {
		_ = unix.Unlinkat(d, instanceTemp, 0)
		return err
	}
	return unix.Fsync(d)
}

// marked reports whether the directory open as dir holds the instance
// marker with the token of this installation, for an access that reads
// or enters: EACCES on the marker counts as no marker there. It means
// the process may not search dir or its InstanceDir folder. In the first
// case nothing in dir can be opened through a source either. The second
// case also arises for DATA_DIR seen through an alias that maps the owner
// away (NFS root_squash, an idmapped or FUSE mount): go/ cannot be
// searched there, but neither can DATA_DIR itself, which
// platform.PrepareDataDir keeps at mode 0700 on every start, so the alias
// cannot be entered. Failing instead would make every folder the process
// cannot search unusable for listing. A rename, removal or change of a
// folder needs no search permission on it; those use instanceAt and
// refuse on EACCES.
func (s *protectedSet) marked(dir int) (bool, error) {
	m, err := s.instanceAt(dir)
	if errors.Is(err, unix.EACCES) {
		return false, nil
	}
	return m, err
}

// instanceAt reports whether the directory open as dir holds the
// instance marker with the token of this installation, itself or in its
// InstanceDir folder. A marker with another content, a link or a FIFO
// under the name does not count; a source cannot create the name
// (reservedName). Every error but ENOENT is returned.
func (s *protectedSet) instanceAt(dir int) (bool, error) {
	if len(s.token) == 0 {
		return false, nil
	}
	if marked, err := s.markerIn(dir); err != nil || marked {
		return marked, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir, InstanceDir, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if !isType(&st, unix.S_IFDIR) {
		return false, nil
	}
	// The folder was there a moment ago: any error now, its absence
	// included, means it changed, and nothing is decided on it.
	n, err := unix.Openat(dir, InstanceDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(n)
	return s.markerIn(n)
}

// markerIn reports whether the directory open as dir holds the marker
// with the token. A marker of the token's size that the process may not
// open or read is decided by unreadableMarker; any other error while it
// is read fails the check.
func (s *protectedSet) markerIn(dir int) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, InstanceMarker, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if !isType(&st, unix.S_IFREG) || st.Size != tokenLen {
		return false, nil
	}
	got, err := readMarker(dir, &st)
	switch {
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return unreadableMarker(&st, processUID), nil
	case err != nil:
		return false, err
	case len(got) != tokenLen:
		return false, errMarkerChanged
	}
	return subtle.ConstantTimeCompare(got, s.token) == 1, nil
}

// processUID is the effective user id of the process.
var processUID = uint32(os.Geteuid()) // #nosec G115 -- a user id is not negative

// unreadableMarker decides about a marker of the token's size that the
// process cannot read. WebSSH writes its marker readable for itself, so
// one owned by the process that it cannot read is not WebSSH's. One owned
// by another account is the marker seen through an alias that maps the
// owner away and hides the content (NFS root_squash, an idmapped mount);
// it counts, so the files beside it stay protected. Only someone who can
// create files of another owner in the shared folder, that is with access
// to the host, can plant such a file; an administrator removes it.
func unreadableMarker(st *unix.Stat_t, uid uint32) bool { return st.Uid != uid }

// reservedName refuses to create, rename onto or change an entry named
// like the instance marker through a source: in any case of letters, and
// with trailing dots or spaces, which an SMB or CIFS share drops as
// Windows does. A file of that name is never made through WebSSH.
func reservedName(name string) error {
	if strings.EqualFold(strings.TrimRight(name, ". "), InstanceMarker) {
		return errReservedName
	}
	return nil
}

// readMarker is readToken; tests replace it to fail.
var readMarker = readToken

// readToken reads the marker described by st in dir without following a
// link, opening a FIFO or reading more than a token.
func readToken(dir int, st *unix.Stat_t) ([]byte, error) {
	n, err := unix.Openat(dir, InstanceMarker, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(n)
	var now unix.Stat_t
	if err := unix.Fstat(n, &now); err != nil {
		return nil, err
	}
	if !isType(&now, unix.S_IFREG) || !sameObject(&now, st) {
		return nil, errNotRegular
	}
	buf := make([]byte, tokenLen+1)
	got := 0
	for got < len(buf) {
		m, err := unix.Read(n, buf[got:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if m == 0 {
			break
		}
		got += m
	}
	return buf[:got], nil
}

// guardAt refuses a rename, removal or change of the entry name in d,
// described by st, when it is a protected directory: by ident, or a
// directory holding the instance marker. Any error on the marker but its
// absence refuses too (instanceAt). A directory of a source whose
// discovery scan is not complete and current is refused as well: it may
// contain DATA_DIR. It runs inside the limiter call that makes the change,
// on the object the change is checked against.
func (b *Backend) guardAt(d int, name string, st *unix.Stat_t) error {
	if !isType(st, unix.S_IFDIR) {
		return nil
	}
	if b.set.protects(st) {
		return errProtected
	}
	n, err := unix.Openat(d, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return errChanged
	}
	if err != nil {
		return err
	}
	defer unix.Close(n)
	var now unix.Stat_t
	if err := unix.Fstat(n, &now); err != nil {
		return err
	}
	if !sameObject(&now, st) {
		return errChanged
	}
	marked, err := b.set.instanceAt(n)
	switch {
	case marked:
		return errProtected
	case err != nil:
		// Not searchable (EACCES) or not readable: what is inside is
		// unknown, and an alias of DATA_DIR that hides its content
		// (root_squash, an idmapped or FUSE mount of another owner)
		// could still be renamed. Reads need no such rule: a folder
		// the process cannot search cannot be entered either.
		return errUncheckable
	}
	above, walked, err := b.above(d)
	if err != nil {
		return err
	}
	return b.src.folderChanges(b.rootID, identOf(&now), above, walked)
}

// above returns the folders from d up to the root when the source was
// only partly checked, so folderChanges can refuse a folder below one the
// scan could not read; walked is false when it did not look.
func (b *Backend) above(d int) (ids []ident, walked bool, err error) {
	if !b.src.partlyChecked() {
		return nil, false, nil
	}
	ids, err = chain(d, b.rootID)
	return ids, true, err
}

// intoChecked refuses to move a folder into dir, a folder below one the
// scan could not read: the folder could then not be changed or seen
// through, and the scan never searched there.
func (b *Backend) intoChecked(dir int) error {
	above, walked, err := b.above(dir)
	if err != nil || !walked {
		return err
	}
	return b.src.belowUnread(above)
}
