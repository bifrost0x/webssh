package e2eseed

import (
	"os"
	"path/filepath"
	"testing"
)

// The scratch tree has the directories a seed shares as local sources,
// each with its marker, and data files name them with {local_dir}.
func TestScratchLocalDir(t *testing.T) {
	sc, err := NewScratch(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Remove()
	for _, marker := range []string{"rw/.webssh-source", "ro/.webssh-source"} {
		if info, err := os.Lstat(filepath.Join(sc.LocalDir, marker)); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s: %v", marker, err)
		}
	}
	if err := sc.WriteDataFiles(map[string]string{"local.json": `{"path": "{local_dir}/rw"}`}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(sc.DataDir, "local.json"))
	if err != nil || string(got) != `{"path": "`+sc.LocalDir+`/rw"}` {
		t.Fatalf("data file = %q, %v", got, err)
	}
}
