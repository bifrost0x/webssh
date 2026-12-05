package backup

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzVerifyMutated damages a valid archive at fuzzer-chosen places and
// may cut it short: verification must fail cleanly or accept it, never
// panic or leave its temporary copy behind.
func FuzzVerifyMutated(f *testing.F) {
	f.Add(uint32(0), byte(0), uint32(0), uint32(0))
	f.Add(uint32(512), byte(0xff), uint32(124), uint32(0))
	f.Add(uint32(0), byte(0), uint32(0), uint32(1024))
	var archive []byte
	f.Fuzz(func(t *testing.T, off uint32, val byte, off2 uint32, cut uint32) {
		if archive == nil {
			archive = validArchive(t)
		}
		data := append([]byte(nil), archive...)
		data[int(off)%len(data)] ^= val
		data[int(off2)%len(data)] ^= byte(off2 >> 8)
		if cut != 0 {
			data = data[:len(data)-int(cut)%len(data)]
		}
		dir := t.TempDir()
		p := filepath.Join(dir, "a.tar")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = Verify(t.Context(), p, probe)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
			t.Fatalf("verification left files behind: %d entries, %v", len(entries), err)
		}
	})
}

func validArchive(t *testing.T) []byte {
	t.Helper()
	path, err := Write(t.TempDir(), newFixture(t).contents())
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- written by this test
	if err != nil {
		t.Fatal(err)
	}
	return b
}
