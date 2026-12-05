package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/config"
)

// aliasedDataDir returns DATA_DIR named through a link and its real path.
func aliasedDataDir(t *testing.T) (link, real string) {
	t.Helper()
	base := t.TempDir()
	real = filepath.Join(base, "real-data")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(base, "data")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	return link, real
}

// `backup create --destination` refuses DATA_DIR also when the
// destination or DATA_DIR names it through a link, including a
// destination in a folder that does not exist yet.
func TestBackupDestinationRefusesDataDirThroughLink(t *testing.T) {
	link, real := aliasedDataDir(t)
	outside := filepath.Join(filepath.Dir(real), "elsewhere")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(real), "other-link")
	if err := os.Symlink(outside, other); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		data, dest string
		ok         bool
	}{
		{link, filepath.Join(real, "a.tar"), false},
		{link, filepath.Join(real, "new", "deeper", "a.tar"), false},
		{real, filepath.Join(link, "a.tar"), false},
		{real, filepath.Join(link, "new", "a.tar"), false},
		{link, link, false},
		{link, filepath.Join(outside, "a.tar"), true},
		{link, filepath.Join(other, "new", "a.tar"), true},
	} {
		got, err := backupDestination(config.Config{DataDir: c.data}, c.dest, time.Now())
		if (err == nil) != c.ok {
			t.Errorf("DATA_DIR %s, destination %s: %q, %v", c.data, c.dest, got, err)
		}
	}
}

// BACKUP_TEMP_DIR must lie outside DATA_DIR, and DATA_DIR outside it,
// however either is named.
func TestBackupNamespaceRefusesDataDirThroughLink(t *testing.T) {
	link, real := aliasedDataDir(t)
	for _, c := range []struct{ data, temp string }{
		{link, filepath.Join(real, "tmp")},
		{real, filepath.Join(link, "tmp")},
		{link, filepath.Join(real, "new", "tmp")},
	} {
		if ns, err := backupNamespace(config.Config{DataDir: c.data, BackupTempDir: c.temp}); err == nil {
			t.Errorf("DATA_DIR %s, BACKUP_TEMP_DIR %s accepted: %s", c.data, c.temp, ns)
		}
	}
	// DATA_DIR inside BACKUP_TEMP_DIR through a link.
	base := t.TempDir()
	temp := filepath.Join(base, "temp")
	if err := os.MkdirAll(filepath.Join(temp, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(temp, "data"), filepath.Join(base, "data")); err != nil {
		t.Fatal(err)
	}
	if ns, err := backupNamespace(config.Config{DataDir: filepath.Join(base, "data"), BackupTempDir: temp}); err == nil {
		t.Errorf("DATA_DIR inside BACKUP_TEMP_DIR through a link accepted: %s", ns)
	}
}
