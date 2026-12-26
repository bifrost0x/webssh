package audit

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

// Random histories of a server and commands beside it: whatever order they
// write, restart, rotate, prune and change the secret in, the check has no finding, and one
// change to the sealed lines always is one.
func TestSealRandomHistories(t *testing.T) {
	for seed := range uint64(300) {
		rnd := rand.New(rand.NewPCG(seed, 1)) // #nosec G404 -- a repeatable test
		s := newSealedLog(t)
		if rnd.IntN(3) == 0 {
			old := s.open(Options{})
			for i := range rnd.IntN(12) {
				old.Event(Info, "BEFORE_THE_SEAL", F("n", i))
			}
			_ = old.Close()
		}
		opts := Options{Seal: s.seal, MaxBytes: int64(300 + rnd.IntN(2500)), BackupCount: 1 + rnd.IntN(4)}
		server, command := s.open(opts), s.open(Options{Seal: s.seal, BackupCount: 4})
		history := ""
		for i := range 20 + rnd.IntN(150) {
			step := rnd.IntN(20)
			history += fmt.Sprintf(" %d", step)
			switch step {
			case 0:
				_ = server.Close()
				server = s.open(opts)
			case 1:
				_ = command.Close()
				command = s.open(Options{Seal: s.seal, BackupCount: opts.BackupCount})
			case 2:
				opts.BackupCount = 1 + rnd.IntN(4)
				if err := server.SetBackupCount(opts.BackupCount); err != nil {
					t.Fatal(err)
				}
			case 3:
				// The secret changes and a restore brings the old one back.
				_ = server.Close()
				other := opts
				other.Seal = testSeal("other")
				server = s.open(other)
				for range 1 + rnd.IntN(4) {
					server.Event(Info, "OTHER_SECRET", F("n", i))
				}
				_ = server.Close()
				server = s.open(opts)
				server.Event(Info, "SERVER", F("n", i))
			case 4, 5, 6:
				command.Event(Info, "COMMAND", F("n", i))
			default:
				server.Event(Info, "SERVER", F("n", i))
			}
			if r := s.check(); wrong(r) {
				t.Fatalf("seed %d after%s: %+v", seed, history, r)
			}
		}
		if !s.tamper(rnd) {
			continue
		}
		if r := s.check(); !wrong(r) {
			t.Fatalf("seed %d: a change was not found: %+v", seed, r)
		}
	}
}

// wrong leaves out the lines of another secret, which are a finding of
// their own.
func wrong(r SealReport) bool { return r.Unsealed+r.Changed+r.Missing > 0 }

// tamper changes, removes or adds one line between the oldest and the
// newest sealed one; the ends are the documented limits of the check. It
// reports false when the rotation left no such line.
func (s sealedLog) tamper(rnd *rand.Rand) bool {
	s.t.Helper()
	files, err := candidateFiles(filepath.Join(s.dir, FileName))
	if err != nil {
		s.t.Fatal(err)
	}
	type place struct{ file, line int }
	var sealed []place
	contents := make([][][]byte, len(files))
	for i := len(files) - 1; i >= 0; i-- {
		raw, err := os.ReadFile(files[i])
		if err != nil {
			s.t.Fatal(err)
		}
		contents[i] = bytes.SplitAfter(raw, []byte("\n"))
		for n, line := range contents[i] {
			if len(line) > 0 && !bytes.Contains(line, []byte("BEFORE_THE_SEAL")) && !bytes.Contains(line, []byte("OTHER_SECRET")) {
				sealed = append(sealed, place{i, n})
			}
		}
	}
	if len(sealed) < 2 {
		return false
	}
	at := sealed[1+rnd.IntN(len(sealed)-1)]
	lines := contents[at.file]
	switch rnd.IntN(3) {
	case 0:
		lines[at.line] = bytes.Replace(lines[at.line], []byte("INFO"), []byte("info"), 1)
	case 1:
		lines[at.line] = nil
	default:
		lines[at.line] = append([]byte("{\"forged\": 1}\n"), lines[at.line]...)
	}
	if err := os.WriteFile(files[at.file], bytes.Join(lines, nil), 0o600); err != nil {
		s.t.Fatal(err)
	}
	return true
}
