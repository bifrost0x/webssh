package audit

import (
	"errors"
	"syscall"
	"time"
)

// openNoFollow is added to every open of a log file: a link in its place
// is refused, not followed, and a FIFO does not block the open. Files of
// the log are checked as regular after the open.
const openNoFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// lockFile takes the exclusive advisory lock on f and returns its release.
// The server and a command beside it both append to the log and its seal;
// the lock keeps a line and its seal entry together.
func lockFile(fd uintptr, wait time.Duration) (unlock func(), err error) {
	return flock(fd, syscall.LOCK_EX, wait)
}

// lockFileShared is the lock of a reader: it waits for a line and its seal
// entry to be complete and needs no write access to the file.
func lockFileShared(fd uintptr) (unlock func(), err error) {
	return flock(fd, syscall.LOCK_SH, lockWait)
}

// lockWait is the longest wait for another holder. A line and its entry
// take microseconds and shortening the seal reads the rotated files once.
const lockWait = 2 * time.Second

var errLocked = errors.New("another program holds the lock")

// flock never waits without end: a program that keeps the lock must not
// stop the server.
func flock(fd uintptr, how int, wait time.Duration) (unlock func(), err error) {
	for deadline := time.Now().Add(wait); ; time.Sleep(2 * time.Millisecond) {
		err = syscall.Flock(int(fd), how|syscall.LOCK_NB) // #nosec G115 -- a file descriptor
		if err != syscall.EINTR && err != syscall.EWOULDBLOCK {
			break
		}
		if !time.Now().Before(deadline) {
			return func() {}, errLocked
		}
	}
	if err != nil {
		return func() {}, err
	}
	return func() { _ = syscall.Flock(int(fd), syscall.LOCK_UN) }, nil // #nosec G115 -- a file descriptor
}

// isLink reports the error of an O_NOFOLLOW open of a link.
func isLink(err error) bool { return errors.Is(err, syscall.ELOOP) }
