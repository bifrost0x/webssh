package audit

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

// SealFileName is the file next to the log that makes changes to the log
// evident. The log keeps its format; older releases ignore the seal.
const SealFileName = "security_audit.seal"

// Seal computes the entries of the seal file: one fixed-width record per
// line of the log,
//
//	<key> <tag> <chain>\n
//
// key names the secret the record was made with, tag is a keyed checksum
// of the line alone (it finds the record of a line) and chain one of the
// previous record and the line (it shows a removed, added or reordered
// line; the first record ever has no previous one). Without the secret
// nobody can make a record that fits. Someone who can write both files can
// still cut off the newest lines together with their records, or put back
// older copies of both files.
type Seal struct {
	mac func(msg []byte) []byte
	key string
}

// NewSeal returns the seal for a MAC under a key of its own (HMAC-SHA256
// under keyring.AuditSeal).
func NewSeal(mac func(msg []byte) []byte) *Seal {
	s := &Seal{mac: mac}
	s.key = s.sum("webssh-audit-key", nil, nil, 4)
	return s
}

const (
	sealKeyLen   = 6  // 4 bytes
	sealTagLen   = 8  // 6 bytes
	sealChainLen = 22 // 16 bytes
	sealRecord   = sealKeyLen + 1 + sealTagLen + 1 + sealChainLen + 1
)

func (s *Seal) sum(domain string, prev, line []byte, n int) string {
	msg := make([]byte, 0, len(domain)+len(prev)+len(line)+2)
	msg = append(append(msg, domain...), 0)
	msg = append(append(msg, prev...), 0)
	return base64.RawURLEncoding.EncodeToString(s.mac(append(msg, line...))[:n])
}

func (s *Seal) tag(line []byte) string { return s.sum("webssh-audit-line", nil, line, 6) }

func (s *Seal) chain(prev string, line []byte) string {
	return s.sum("webssh-audit-chain", []byte(prev), line, 16)
}

// sealFile appends the records. Several processes share the file: every
// append happens under the lock and continues the chain of the record that
// is last at that moment.
type sealFile struct {
	seal *Seal
	file *os.File
	size int64  // after this process's last append
	prev string // the record that ends at size
	busy bool   // the last lock was not free in time
}

func openSeal(path string, seal *Seal) (*sealFile, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|openNoFollow, 0o600) // #nosec G304 -- the log directory of the data directory
	if err != nil {
		return nil, fmt.Errorf("audit: open seal: %w", err)
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("audit: %s is not a regular file", path)
	}
	// A file system without locks fails here once, not at every line.
	unlock, err := lockSeal(f.Fd(), 0)
	if err != nil && !errors.Is(err, errLocked) {
		_ = f.Close()
		return nil, fmt.Errorf("audit: lock seal: %w", err)
	}
	unlock()
	return &sealFile{seal: seal, file: f, size: -1}, nil
}

// lock is taken before the line is written and released after its record.
// Every sign-in writes a line, so only the first one waits for a program
// that keeps the lock.
func (s *sealFile) lock() (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	wait := lockWait
	if s.busy {
		wait = 0
	}
	unlock, err := lockSeal(s.file.Fd(), wait)
	s.busy = errors.Is(err, errLocked)
	return unlock, err
}

// lockSeal is replaced by the test of a lock that cannot be taken.
var lockSeal = lockFile

// add appends the record of line; the caller holds the lock.
func (s *sealFile) add(line string) error {
	if s == nil {
		return nil
	}
	st, err := s.file.Stat()
	if err != nil {
		return fmt.Errorf("audit: seal: %w", err)
	}
	size := st.Size()
	// A record cut short by a crash is dropped, so the records stay aligned.
	if rest := size % sealRecord; rest != 0 {
		size -= rest
		if err := s.file.Truncate(size); err != nil {
			return fmt.Errorf("audit: seal: %w", err)
		}
	}
	if size != s.size {
		if s.prev, err = lastRecord(s.file, size); err != nil {
			return fmt.Errorf("audit: seal: %w", err)
		}
	}
	record := s.seal.key + " " + s.seal.tag([]byte(line)) + " " + s.seal.chain(s.prev, []byte(line))
	if _, err := io.WriteString(s.file, record+"\n"); err != nil {
		s.size = -1
		return fmt.Errorf("audit: seal: %w", err)
	}
	s.size, s.prev = size+sealRecord, record
	return nil
}

func lastRecord(f *os.File, size int64) (string, error) {
	if size == 0 {
		return "", nil
	}
	rec := make([]byte, sealRecord)
	if _, err := f.ReadAt(rec, size-sealRecord); err != nil {
		return "", err
	}
	return string(rec[:sealRecord-1]), nil
}

// keep shortens the seal to its newest records, as many as the log has
// lines after a rotation; the caller holds the lock. The file is rewritten
// in place, because the other writers keep it open: a crash in between
// loses the records, and the check reports their lines as unsealed.
func (s *sealFile) keep(records int64) error {
	if s == nil {
		return nil
	}
	st, err := s.file.Stat()
	if err != nil {
		return err
	}
	size := st.Size() - st.Size()%sealRecord
	if size <= records*sealRecord {
		return nil
	}
	tail := make([]byte, records*sealRecord)
	if _, err := s.file.ReadAt(tail, size-int64(len(tail))); err != nil {
		return err
	}
	if err := s.file.Truncate(0); err != nil {
		return err
	}
	_, err = s.file.Write(tail)
	s.size = -1
	return err
}

func (s *sealFile) close() error {
	if s == nil {
		return nil
	}
	return s.file.Close()
}

// countLines is the number of lines in the rotated files of path.
func countLines(path string, backups int) (int64, error) {
	var n int64
	buf := make([]byte, 64<<10)
	for i := 1; i <= backups; i++ {
		f, err := os.OpenFile(path+"."+strconv.Itoa(i), os.O_RDONLY|openNoFollow, 0) // #nosec G304 -- rotated files of the log
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		for {
			read, err := f.Read(buf)
			n += int64(bytes.Count(buf[:read], []byte{'\n'}))
			if err != nil {
				_ = f.Close()
				if err != io.EOF {
					return 0, err
				}
				break
			}
		}
	}
	return n, nil
}
