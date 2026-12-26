package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A restore can bring back the secret from before a rotation. The lines
// sealed in between cannot be checked, and the report says why.
func TestSealWithAnotherSecretInBetween(t *testing.T) {
	s := newSealedLog(t)
	other := s
	other.seal = testSeal("other")
	s.write(3)
	other.write(2)
	s.write(2)
	if r := s.check(); r.Intact() || r.Sealed != 5 || r.Foreign != 2 || r.Unsealed+r.Changed+r.Missing != 0 || r.First != FileName+":4" {
		t.Fatalf("report %+v", r)
	}
	forged := []byte("{\"forged\": true}\n")
	s.edit(FileName, func(raw []byte) []byte {
		lines := bytes.SplitAfter(raw, []byte("\n"))
		lines[4] = append(lines[4], forged...)
		return bytes.Join(lines, nil)
	})
	if r := s.check(); r.Unsealed != 1 || r.Foreign != 2 {
		t.Fatalf("a line added in between: %+v", r)
	}
}

// Whoever can write both files can rewrite lines and invent records for
// them. The next genuine line continues such a record, but it does not make
// the lines before it pass.
func TestSealWithInventedRecords(t *testing.T) {
	s := newSealedLog(t)
	s.write(5)
	s.edit(FileName, func(raw []byte) []byte { return bytes.ReplaceAll(raw, []byte("n=3"), []byte("n=7")) })
	s.edit(SealFileName, func(raw []byte) []byte {
		invented := "AAAAAA" + string(raw[sealKeyLen:sealRecord])
		return append(raw[:3*sealRecord:3*sealRecord], strings.Repeat(invented, 2)...)
	})
	if r := s.check(); r.Foreign != 2 || r.First != FileName+":4" {
		t.Fatalf("report %+v", r)
	}
	s.write(1)
	if r := s.check(); r.Intact() || r.Foreign != 2 || r.First != FileName+":4" {
		t.Fatalf("report after the next line %+v", r)
	}
}

// The oldest lines also leave with a rotation, which a release without the
// seal does without shortening it: their entries are named, not a finding.
func TestSealNamesEntriesOlderThanTheLog(t *testing.T) {
	s := newSealedLog(t)
	s.write(5)
	s.edit(FileName, func(raw []byte) []byte { return dropLine(0)(dropLine(0)(raw)) })
	if r := s.check(); !r.Intact() || r.Sealed != 3 || r.Older != 2 {
		t.Fatalf("report %+v", r)
	}
}

func TestSealIgnoresCopiesBesideTheLog(t *testing.T) {
	s := newSealedLog(t)
	s.write(3)
	raw, err := os.ReadFile(filepath.Join(s.dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".bak", ".1.gz", ".old.1"} {
		if err := os.WriteFile(filepath.Join(s.dir, FileName+name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if r := s.check(); !r.Intact() || r.Lines != 3 || r.Sealed != 3 {
		t.Fatalf("report %+v", r)
	}
}

// A full disk or a crash can leave half a line. The next one starts on a
// line of its own and stays sealed.
func TestLineAfterOneCutShort(t *testing.T) {
	s := newSealedLog(t)
	s.write(2)
	s.edit(FileName, func(raw []byte) []byte { return append(raw, "{\"timestamp\": \"20"...) })
	s.write(2)
	if r := s.check(); r.Lines != 5 || r.Sealed != 4 || r.Unsealed != 1 || r.Missing != 0 || r.First != FileName+":3" {
		t.Fatalf("report %+v", r)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), "\n"); n != 5 {
		t.Fatalf("%d line ends in %q", n, raw)
	}
}
