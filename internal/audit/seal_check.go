package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// SealReport is what CheckSeal found.
type SealReport struct {
	Lines  int // lines of the log and its rotated files
	Sealed int // lines whose record fits
	// Since is the timestamp of the oldest sealed line and Earlier the
	// number of lines before it: the log from before the seal existed.
	Since   string
	Earlier int
	// Older records have no line: they are older than the oldest sealed
	// line, which rotated out or was removed.
	Older int
	// Unsealed lines come after the oldest sealed one and have no record:
	// added or changed afterwards, or written by a release without a seal.
	Unsealed int
	// Changed lines have a record that does not continue the chain: a line
	// before them was removed or the order was changed.
	Changed int
	// Missing records are of this secret and later than the oldest sealed
	// line, but their lines are gone.
	Missing int
	// Foreign lines lie between sealed ones where the seal has records of
	// another secret. A restore that brings an earlier secret back leaves
	// them, and so does somebody who rewrites lines and invents the records.
	Foreign int
	// First is the place of the first finding: "<file>:<line>", or where
	// in the log sealed lines are gone.
	First string
	// OtherKey records were made with another SECRET_KEY and say nothing.
	OtherKey int
}

// Intact reports that nothing speaks for a change of the sealed lines.
func (r SealReport) Intact() bool { return r.Unsealed+r.Changed+r.Missing+r.Foreign == 0 }

// Unchecked reports a log of which no line is sealed: the seal is missing,
// empty or of another secret, and the check says nothing about the log.
func (r SealReport) Unchecked() bool { return r.Lines > 0 && r.Sealed == 0 }

// sealRecords is the seal file as read, with the records of this secret
// findable by their tag. It costs about 70 bytes a line of the log.
type sealRecords struct {
	raw   []byte
	key   string
	first map[[sealTagLen]byte]int // the oldest record with a tag
	next  []int                    // the next record with the same tag, or -1
}

func newSealRecords(raw []byte, key string) *sealRecords {
	raw = raw[:len(raw)-len(raw)%sealRecord]
	s := &sealRecords{raw: raw, key: key, first: map[[sealTagLen]byte]int{}, next: make([]int, len(raw)/sealRecord)}
	for i := s.len() - 1; i >= 0; i-- {
		s.next[i] = -1
		if !s.own(i) {
			continue
		}
		tag := [sealTagLen]byte(s.text(i)[sealKeyLen+1:])
		if later, ok := s.first[tag]; ok {
			s.next[i] = later
		}
		s.first[tag] = i
	}
	return s
}

func (s *sealRecords) len() int { return len(s.next) }

// text is record i without its line end.
func (s *sealRecords) text(i int) []byte { return s.raw[i*sealRecord : (i+1)*sealRecord-1] }

func (s *sealRecords) own(i int) bool { return string(s.text(i)[:sealKeyLen]) == s.key }

func (s *sealRecords) chain(i int) string { return string(s.text(i)[sealKeyLen+1+sealTagLen+1:]) }

// find is the oldest record after last with tag, or -1.
func (s *sealRecords) find(tag string, last int) int {
	at, ok := s.first[[sealTagLen]byte([]byte(tag))]
	if !ok {
		return -1
	}
	for at >= 0 && at <= last {
		at = s.next[at]
	}
	return at
}

// foreign counts the records of another secret between the newest own one
// before at, but not before from, and at.
func (s *sealRecords) foreign(from, at int) (n int) {
	for i := at - 1; i >= from && !s.own(i); i-- {
		n++
	}
	return n
}

// owned counts the records of this secret in [from, to).
func (s *sealRecords) owned(from, to int) (n int) {
	for i := from; i < min(to, s.len()); i++ {
		if s.own(i) {
			n++
		}
	}
	return n
}

// logFile is a file of the log, open, with the size it had when the
// snapshot was taken.
type logFile struct {
	name string
	file *os.File
	size int64
}

// logSnapshot is the log and its seal as they were at one moment, so that
// a check beside a running server compares what belongs together. The log
// files stay open and are read one after the other; only the seal is held
// in memory.
type logSnapshot struct {
	records []byte
	files   []logFile // oldest first
}

func openRegular(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNoFollow, 0) // #nosec G304 -- a file of the audit log directory
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, errNotRegular
	}
	return f, st.Size(), nil
}

// openSnapshot reads the seal and opens the log files under the lock the
// writers take, which is released again before the log is read.
func openSnapshot(logsDir string) (_ *logSnapshot, err error) {
	snap := &logSnapshot{}
	defer func() {
		if err != nil {
			snap.close()
		}
	}()
	seal, _, err := openRegular(filepath.Join(logsDir, SealFileName))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("audit: read seal: %w", err)
	default:
		defer seal.Close()
		unlock, err := lockFileShared(seal.Fd())
		if err != nil {
			return nil, fmt.Errorf("audit: lock seal: %w", err)
		}
		defer unlock()
		if snap.records, err = io.ReadAll(seal); err != nil {
			return nil, fmt.Errorf("audit: read seal: %w", err)
		}
	}
	paths, err := candidateFiles(filepath.Join(logsDir, FileName))
	if err != nil {
		return nil, fmt.Errorf("audit: list log files: %w", err)
	}
	slices.Reverse(paths)
	for _, path := range paths {
		// A copy or a compressed file beside the log is not part of it.
		suffix := strings.TrimPrefix(filepath.Base(path), FileName)
		if strings.Trim(suffix, ".0123456789") != "" {
			continue
		}
		f, size, err := openRegular(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("audit: read %s: %w", filepath.Base(path), err)
		}
		snap.files = append(snap.files, logFile{filepath.Base(path), f, size})
	}
	return snap, nil
}

func (s *logSnapshot) close() {
	for _, f := range s.files {
		_ = f.file.Close()
	}
}

// CheckSeal compares the audit log in logsDir with its seal. It can run
// beside a server: lines written after its start are not part of it.
func CheckSeal(logsDir string, seal *Seal) (SealReport, error) {
	snap, err := openSnapshot(logsDir)
	if err != nil {
		return SealReport{}, err
	}
	defer snap.close()
	return snap.check(seal)
}

func (s *logSnapshot) check(seal *Seal) (SealReport, error) {
	var r SealReport
	records := newSealRecords(s.records, seal.key)
	r.OtherKey = records.len() - records.owned(0, records.len())
	found := func(count *int, n int, place string) {
		if *count += n; n > 0 && r.First == "" {
			r.First = place
		}
	}
	// first is the oldest record with a line; started says that it is the
	// first record the seal ever had.
	last, first, started := -1, -1, false
	// Lines without a record since the last one that has one, and where
	// they begin.
	pending, pendingAt := 0, ""
	unsealed := func(at int) {
		foreign := min(pending, records.foreign(last+1, at))
		found(&r.Foreign, foreign, pendingAt)
		found(&r.Unsealed, pending-foreign, pendingAt)
		pending = 0
	}
	for _, f := range s.files {
		in := bufio.NewReaderSize(io.LimitReader(f.file, f.size), 64<<10)
		for number := 1; ; number++ {
			line, err := in.ReadBytes('\n')
			if err != nil && err != io.EOF {
				return r, fmt.Errorf("audit: read %s: %w", f.name, err)
			}
			if len(line) == 0 {
				break
			}
			place := fmt.Sprintf("%s:%d", f.name, number)
			r.Lines++
			at := records.find(seal.tag(line), last)
			if at < 0 {
				if pending++; pending == 1 {
					pendingAt = place
				}
				continue
			}
			prev := ""
			if at > 0 {
				prev = string(records.text(at - 1))
			}
			fits := seal.chain(prev, line) == records.chain(at)
			if last < 0 {
				first, started, r.Since = at, fits && at == 0, timestampOf(line)
				r.Older = records.owned(0, first)
				// Lines older than the seal exist only while it still starts
				// with its first record, or with records of an earlier
				// secret. Otherwise they took the place of sealed lines.
				if r.Older == 0 && (first > 0 || started) {
					r.Earlier, pending = pending, 0
				}
			}
			unsealed(at)
			if last >= 0 {
				found(&r.Missing, records.owned(last+1, at), "before "+place)
			}
			// The records before the first one rotated out; there is nothing
			// to compare it with.
			if fits || at == 0 {
				r.Sealed++
			} else {
				found(&r.Changed, 1, place)
			}
			last = at
		}
	}
	if last < 0 {
		r.Earlier = pending
	} else {
		unsealed(records.len())
	}
	// Without any sealed line, every record has lost its line.
	found(&r.Missing, records.owned(last+1, records.len()), "the end of the log")
	return r, nil
}

// timestampOf is the timestamp field of a line as written by Logger.line.
func timestampOf(line []byte) string {
	const prefix = `{"timestamp": "`
	if !bytes.HasPrefix(line, []byte(prefix)) {
		return ""
	}
	rest := line[len(prefix):]
	if before, _, ok := bytes.Cut(rest, []byte{'"'}); ok {
		return string(before)
	}
	return ""
}
