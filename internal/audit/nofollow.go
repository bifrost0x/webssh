package audit

import (
	"errors"
	"syscall"
)

// openNoFollow is added to every open of a log file: a link in its place
// is refused, not followed, and a FIFO does not block the open. Files of
// the log are checked as regular after the open.
const openNoFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// lockFile takes the exclusive advisory lock on f and returns its release.
// The server and a command beside it both append to the log and its seal;
// the lock keeps a line and its seal entry together.
func lockFile(fd uintptr) (unlock func(), err error) { return flock(fd, syscall.LOCK_EX) }

// lockFileShared is the lock of a reader: it waits for a line and its seal
// entry to be complete and needs no write access to the file.
func lockFileShared(fd uintptr) (unlock func(), err error) { return flock(fd, syscall.LOCK_SH) }

func flock(fd uintptr, how int) (unlock func(), err error) {
	for {
		err = syscall.Flock(int(fd), how) // #nosec G115 -- a file descriptor
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return func() {}, err
	}
	return func() { _ = syscall.Flock(int(fd), syscall.LOCK_UN) }, nil // #nosec G115 -- a file descriptor
}

// isLink reports the error of an O_NOFOLLOW open of a link.
func isLink(err error) bool { return errors.Is(err, syscall.ELOOP) }
