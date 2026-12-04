package legacy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The paths the legacy digest leaves out are those of the releases that
// recorded migrations (3.4 to 3.5.2). A path added here would change the
// digest of an installation that had a file of that name when the
// migration was recorded, and its next start would stop in S3.
func TestRuntimePathsMatchRecordedDigests(t *testing.T) {
	want := []string{"logs", "tmp", ".access-revocations", ".ldap-revocation-fences", "go"}
	if !slices.Equal(runtimePaths, want) {
		t.Fatalf("runtime paths %v, want %v", runtimePaths, want)
	}
	dir := t.TempDir()
	for name, content := range map[string]string{
		"app.db": "db", "backups/old.tar": "user file", ".webssh-instance": "user file", "go/.webssh-instance": "marker",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := scanSource(dir, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range l.Files {
		got = append(got, f.Path)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{".webssh-instance", "app.db", "backups/old.tar"}) {
		t.Fatalf("listing %v", got)
	}
}
