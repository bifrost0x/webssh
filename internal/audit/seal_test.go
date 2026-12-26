package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testSeal(key string) *Seal {
	return NewSeal(func(msg []byte) []byte {
		m := hmac.New(sha256.New, []byte(key))
		m.Write(msg)
		return m.Sum(nil)
	})
}

type sealedLog struct {
	t    *testing.T
	dir  string
	seal *Seal
}

func newSealedLog(t *testing.T) sealedLog {
	return sealedLog{t: t, dir: t.TempDir(), seal: testSeal("key")}
}

func (s sealedLog) open(o Options) *Logger {
	s.t.Helper()
	if o.BackupCount == 0 {
		o.BackupCount = 2
	}
	l, err := Open(s.dir, o)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = l.Close() })
	return l
}

// write appends n events through a logger with the seal.
func (s sealedLog) write(n int) {
	s.t.Helper()
	l := s.open(Options{Seal: s.seal})
	for i := range n {
		l.Event(Info, "EVENT", F("n", i))
	}
	if err := l.Close(); err != nil {
		s.t.Fatal(err)
	}
}

func (s sealedLog) check() SealReport {
	s.t.Helper()
	r, err := CheckSeal(s.dir, s.seal)
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

// edit rewrites a file of the log directory.
func (s sealedLog) edit(name string, change func([]byte) []byte) {
	s.t.Helper()
	path := filepath.Join(s.dir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, change(raw), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func dropLine(n int) func([]byte) []byte {
	return func(raw []byte) []byte {
		lines := bytes.SplitAfter(raw, []byte("\n"))
		return bytes.Join(append(lines[:n:n], lines[n+1:]...), nil)
	}
}

func TestSealCoversEveryLine(t *testing.T) {
	s := newSealedLog(t)
	// Lines from before the seal existed stay unsealed and are no finding.
	old := s.open(Options{})
	old.Event(Info, "OLD")
	_ = old.Close()
	s.write(5)
	if r := s.check(); !r.Intact() || r.Lines != 6 || r.Sealed != 5 || r.Earlier != 1 || r.Since == "" {
		t.Fatalf("report %+v", r)
	}
}

func TestSealShowsChanges(t *testing.T) {
	tests := []struct {
		name   string
		tamper func(s sealedLog)
		want   SealReport
	}{
		{"a changed line", func(s sealedLog) {
			s.edit(FileName, func(raw []byte) []byte { return bytes.Replace(raw, []byte("n=2"), []byte("n=7"), 1) })
		}, SealReport{Lines: 5, Sealed: 4, Unsealed: 1, Missing: 1, First: FileName + ":3"}},
		{"the oldest line changed", func(s sealedLog) {
			s.edit(FileName, func(raw []byte) []byte { return bytes.Replace(raw, []byte("n=0"), []byte("n=9"), 1) })
		}, SealReport{Lines: 5, Sealed: 4, Older: 1, Unsealed: 1, First: FileName + ":1"}},
		{"the oldest line changed and its record removed", func(s sealedLog) {
			s.edit(FileName, func(raw []byte) []byte { return bytes.Replace(raw, []byte("n=0"), []byte("n=9"), 1) })
			s.edit(SealFileName, dropLine(0))
		}, SealReport{Lines: 5, Sealed: 4, Unsealed: 1, First: FileName + ":1"}},
		{"an added line", func(s sealedLog) {
			s.edit(FileName, func(raw []byte) []byte { return append(raw, "{\"forged\": true}\n"...) })
		}, SealReport{Lines: 6, Sealed: 5, Unsealed: 1, First: FileName + ":6"}},
		{"a removed line", func(s sealedLog) { s.edit(FileName, dropLine(2)) },
			SealReport{Lines: 4, Sealed: 4, Missing: 1, First: "before " + FileName + ":3"}},
		{"a removed line and its record", func(s sealedLog) {
			s.edit(FileName, dropLine(2))
			s.edit(SealFileName, dropLine(2))
		}, SealReport{Lines: 4, Sealed: 3, Changed: 1, First: FileName + ":3"}},
		{"swapped lines", func(s sealedLog) {
			s.edit(FileName, func(raw []byte) []byte {
				l := bytes.SplitAfter(raw, []byte("\n"))
				l[1], l[2] = l[2], l[1]
				return bytes.Join(l, nil)
			})
		}, SealReport{Lines: 5, Sealed: 4, Unsealed: 1, Missing: 1, First: "before " + FileName + ":2"}},
		{"removed newest lines", func(s sealedLog) {
			s.edit(FileName, func(raw []byte) []byte { return dropLine(3)(dropLine(3)(raw)) })
		}, SealReport{Lines: 3, Sealed: 3, Missing: 2, First: "the end of the log"}},
		{"an emptied log", func(s sealedLog) { s.edit(FileName, func([]byte) []byte { return nil }) },
			SealReport{Missing: 5, First: "the end of the log"}},
		{"a line written without the seal", func(s sealedLog) {
			l := s.open(Options{})
			l.Event(Info, "OTHER RELEASE")
			_ = l.Close()
			s.write(1)
		}, SealReport{Lines: 7, Sealed: 6, Unsealed: 1, First: FileName + ":6"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSealedLog(t)
			s.write(5)
			tt.tamper(s)
			got := s.check()
			tt.want.Since, got.Since = "", ""
			if got != tt.want || got.Intact() {
				t.Fatalf("report %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Documented limits: without a copy elsewhere, cutting the newest lines
// together with their records leaves a log that fits its seal.
func TestSealDoesNotShowACutOfBothFiles(t *testing.T) {
	s := newSealedLog(t)
	s.write(5)
	s.edit(FileName, dropLine(4))
	s.edit(SealFileName, dropLine(4))
	if r := s.check(); !r.Intact() || r.Sealed != 4 {
		t.Fatalf("report %+v", r)
	}
}

func TestSealNeedsTheSecret(t *testing.T) {
	s := newSealedLog(t)
	s.write(3)
	// Records made with another secret do not vouch for anything.
	forger := sealedLog{t: t, dir: s.dir, seal: testSeal("guess")}
	forger.write(2)
	if r := s.check(); r.Intact() || r.Sealed != 3 || r.Foreign != 2 || r.OtherKey != 2 {
		t.Fatalf("report %+v", r)
	}
	// After SECRET_KEY changed, the older lines count as the time before.
	if r := forger.check(); !r.Intact() || r.Sealed != 2 || r.Earlier != 3 || r.OtherKey != 3 {
		t.Fatalf("report with the new secret %+v", r)
	}
}

func TestSealFollowsRotation(t *testing.T) {
	s := newSealedLog(t)
	l := s.open(Options{Seal: s.seal, MaxBytes: 2000, BackupCount: 2})
	for i := range 200 {
		l.Event(Info, "EVENT", F("n", i))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	r := s.check()
	if !r.Intact() || r.Sealed != r.Lines || r.Lines == 0 || r.Lines >= 200 {
		t.Fatalf("report %+v", r)
	}
	st, err := os.Stat(filepath.Join(s.dir, SealFileName))
	if err != nil {
		t.Fatal(err)
	}
	// The seal is shortened at each rotation; it holds the records of the
	// rotated files and of the current one.
	if st.Size()%sealRecord != 0 || st.Size() != int64(r.Lines)*sealRecord {
		t.Fatalf("seal of %d bytes for %d lines", st.Size(), r.Lines)
	}
}

// A command beside the server appends through its own Logger.
func TestSealWithTwoWriters(t *testing.T) {
	s := newSealedLog(t)
	server, command := s.open(Options{Seal: s.seal}), s.open(Options{Seal: s.seal})
	for i := range 6 {
		server.Event(Info, "SERVER", F("n", i))
		if i%2 == 0 {
			command.Event(Info, "COMMAND", F("n", i))
		}
	}
	if r := s.check(); !r.Intact() || r.Sealed != 9 {
		t.Fatalf("report %+v", r)
	}
}

func TestSealDropsARecordCutShort(t *testing.T) {
	s := newSealedLog(t)
	s.write(2)
	s.edit(SealFileName, func(raw []byte) []byte { return append(raw, "half a rec"...) })
	s.write(2)
	if r := s.check(); !r.Intact() || r.Sealed != 4 {
		t.Fatalf("report %+v", r)
	}
}

// A seal that cannot be used does not stop the log: the start succeeds, the
// lines are written and the check reports them.
func TestSealThatCannotBeOpened(t *testing.T) {
	s := newSealedLog(t)
	elsewhere := filepath.Join(s.dir, "elsewhere")
	if err := os.Symlink(elsewhere, filepath.Join(s.dir, SealFileName)); err != nil {
		t.Fatal(err)
	}
	l := s.open(Options{Seal: s.seal})
	if l.SealError() == nil {
		t.Fatal("a link as seal was accepted")
	}
	l.Event(Info, "EVENT")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(elsewhere); !os.IsNotExist(err) {
		t.Fatalf("the link was followed: %v", err)
	}
	if err := os.Remove(filepath.Join(s.dir, SealFileName)); err != nil {
		t.Fatal(err)
	}
	if r := s.check(); r.Lines != 1 || !r.Unchecked() {
		t.Fatalf("report %+v", r)
	}
}

// A command opened before the server rotates the log writes afterwards.
func TestSealWithACommandAcrossRotation(t *testing.T) {
	s := newSealedLog(t)
	server := s.open(Options{Seal: s.seal, MaxBytes: 2000, BackupCount: 5})
	command := s.open(Options{Seal: s.seal, BackupCount: 5})
	for i := range 30 {
		server.Event(Info, "SERVER", F("n", i))
	}
	command.Event(Info, "COMMAND")
	server.Event(Info, "AFTER")
	if r := s.check(); !r.Intact() || r.Sealed != 32 {
		t.Fatalf("report %+v", r)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, FileName))
	if err != nil || !bytes.Contains(raw, []byte("COMMAND")) {
		t.Fatalf("the line of the command is not in the current file: %q, %v", raw, err)
	}
}

// The check works on the log as it was at its start: what the server
// writes and rotates meanwhile is neither missing nor unsealed.
func TestSealCheckBesideAWriter(t *testing.T) {
	s := newSealedLog(t)
	l := s.open(Options{Seal: s.seal, MaxBytes: 2000, BackupCount: 2})
	for i := range 30 {
		l.Event(Info, "EVENT", F("n", i))
	}
	want := s.check()
	snap, err := openSnapshot(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.close()
	for i := range 200 {
		l.Event(Info, "LATER", F("n", i))
	}
	if got, err := snap.check(s.seal); err != nil || got != want || !got.Intact() || got.Lines == 0 {
		t.Fatalf("report %+v (%v), want %+v", got, err, want)
	}
}

func TestSealCheckReadsRegularFilesOnly(t *testing.T) {
	for _, name := range []string{SealFileName, FileName, FileName + ".1"} {
		s := newSealedLog(t)
		s.write(2)
		path := filepath.Join(s.dir, name)
		_ = os.Remove(path)
		if err := os.Symlink(filepath.Join(s.dir, "elsewhere"), path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, "elsewhere"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckSeal(s.dir, s.seal); err == nil {
			t.Fatalf("a link as %s was read", name)
		}
	}
}

// Lowering the number of kept files removes the oldest ones at once; their
// records stay until the next rotation and are no finding.
func TestSealAfterPruning(t *testing.T) {
	s := newSealedLog(t)
	l := s.open(Options{Seal: s.seal, MaxBytes: 2000, BackupCount: 4})
	for i := range 200 {
		l.Event(Info, "EVENT", F("n", i))
	}
	before := s.check()
	if err := l.SetBackupCount(1); err != nil {
		t.Fatal(err)
	}
	if r := s.check(); !r.Intact() || r.Sealed != r.Lines || r.Lines == 0 || r.Lines >= before.Lines {
		t.Fatalf("report %+v after pruning, %+v before", r, before)
	}
}

// Without the lock another writer may be between a line and its record:
// the line is still written, but gets no record.
func TestSealWithoutTheLock(t *testing.T) {
	s := newSealedLog(t)
	l := s.open(Options{Seal: s.seal})
	l.Event(Info, "FIRST")
	lockSeal = func(uintptr, time.Duration) (func(), error) { return func() {}, os.ErrPermission }
	t.Cleanup(func() { lockSeal = lockFile })
	l.Event(Info, "UNLOCKED")
	if l.SealError() == nil || l.lastErr != nil {
		t.Fatalf("seal error %v, log error %v", l.SealError(), l.lastErr)
	}
	lockSeal = lockFile
	l.Event(Info, "LAST")
	if r := s.check(); r.Lines != 3 || r.Sealed != 2 || r.Unsealed != 1 || r.Changed+r.Missing != 0 {
		t.Fatalf("report %+v", r)
	}
}

// Another program that keeps the lock delays one line, not the start and
// not every sign-in; once it lets go, lines are sealed again.
func TestSealWhileTheLockIsHeld(t *testing.T) {
	s := newSealedLog(t)
	s.write(1)
	f, err := os.Open(filepath.Join(s.dir, SealFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	release, err := lockFile(f.Fd(), 0)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	l := s.open(Options{Seal: s.seal})
	if l.SealError() != nil || time.Since(started) > lockWait/2 {
		t.Fatalf("open took %v: %v", time.Since(started), l.SealError())
	}
	for range 5 {
		l.Event(Info, "HELD")
	}
	if took := time.Since(started); took < lockWait || took > 2*lockWait {
		t.Fatalf("five lines took %v", took)
	}
	release()
	l.Event(Info, "FREE")
	// The lines are in the log, so a command does not fail over its seal.
	if err := l.Close(); err != nil || l.SealError() != nil {
		t.Fatalf("close: %v, seal: %v", err, l.SealError())
	}
	if r := s.check(); r.Lines != 7 || r.Sealed != 2 || r.Unsealed != 5 || r.Changed+r.Missing != 0 {
		t.Fatalf("report %+v", r)
	}
}
