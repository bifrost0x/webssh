package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
)

// followRotation opens the log again when another process rotated it: a
// command that waits for a password may be older than the current file, and
// its line would end up in the middle of the rotated ones. If that fails,
// the open file stays in use.
func (l *Logger) followRotation() error {
	open, err := l.file.Stat()
	if err != nil {
		return fmt.Errorf("audit: stat log: %w", err)
	}
	if current, err := os.Lstat(l.path); err == nil && os.SameFile(open, current) {
		return nil
	}
	old := l.file
	if err := l.open(); err != nil {
		return err
	}
	return old.Close()
}

// rolloverIfNeeded is RotatingFileHandler.shouldRollover/doRollover: an
// empty file is never rotated; otherwise the file rotates when the new
// line would reach MaxBytes.
func (l *Logger) rolloverIfNeeded(n int64, seal *sealFile) error {
	if l.opts.MaxBytes <= 0 || l.size == 0 || l.size+n < l.opts.MaxBytes {
		return nil
	}
	if err := l.file.Close(); err != nil {
		l.file = nil
		return fmt.Errorf("audit: close for rotation: %w", err)
	}
	l.file = nil
	for i := l.opts.BackupCount - 1; i >= 1; i-- {
		src := l.path + "." + strconv.Itoa(i)
		if _, err := os.Stat(src); err == nil {
			if err := os.Rename(src, l.path+"."+strconv.Itoa(i+1)); err != nil {
				return errors.Join(fmt.Errorf("audit: rotate: %w", err), l.open())
			}
		}
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(fmt.Errorf("audit: rotate: %w", err), l.open())
	}
	if err := l.open(); err != nil || seal == nil {
		return err
	}
	// The current file is empty now; the seal keeps a record for every
	// line of the rotated ones.
	lines, err := countLines(l.path, l.opts.BackupCount)
	if err == nil {
		err = seal.keep(lines)
	}
	if err != nil {
		l.sealed(fmt.Errorf("audit: shorten seal: %w", err))
	}
	return nil
}
