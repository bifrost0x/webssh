package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/files/local"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/migrate/legacy"
)

// `backup create` without --destination writes into DATA_DIR/backups,
// never next to DATA_DIR, and the archive restores from there.
func TestBackupCreateDefaultDestination(t *testing.T) {
	dir := adminEnv(t)
	if code, _, e := runIn(t, "fixture-pw1\nfixture-pw1\n", "webssh", "create-admin", "--username", "admin1"); code != 0 {
		t.Fatal(e)
	}
	code, out, e := runIn(t, "", "webssh", "backup", "create", "--confirm-offline")
	want := "Backup created and verified: " + filepath.Join(dir, keyring.BackupsDirName, "webssh-backup-")
	if code != 0 || !strings.HasPrefix(out, want) {
		t.Fatalf("create: %d %q %q, want %q", code, out, e, want)
	}
	archive := strings.TrimPrefix(out, "Backup created and verified: ")
	archive = archive[:strings.Index(archive, " (")]
	if st, err := os.Lstat(filepath.Dir(archive)); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("folder %v %v", st, err)
	}
	if beside, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), "webssh-backup-*.tar")); len(beside) != 0 {
		t.Fatalf("archive next to DATA_DIR: %v", beside)
	}
	if code, _, e := runIn(t, "", "webssh", "backup", "restore", archive, "--confirm-offline"); code != 0 {
		t.Fatalf("restore from the folder: %d %q", code, e)
	}
	// A link under the folder's name is not followed.
	must(t, os.Rename(filepath.Join(dir, keyring.BackupsDirName), filepath.Join(dir, "elsewhere")))
	must(t, os.Symlink("elsewhere", filepath.Join(dir, keyring.BackupsDirName)))
	code, out, e = runIn(t, "", "webssh", "backup", "create", "--confirm-offline")
	if code != 0 || strings.Contains(out, filepath.Join(dir, keyring.BackupsDirName)) || strings.Contains(out, "elsewhere") {
		t.Fatalf("create beside a link: %d %q %q", code, out, e)
	}
}

// While the 3.3 data is in DATA_DIR (S2), nothing new is written at its
// top: the instance marker goes into go/, the archive into the backup
// folder, and the next start is still S2.
func TestNothingNewInDataDirWithLegacyData(t *testing.T) {
	dir := extractGolden(t, "datadir-extended.tar")
	rotationEnv(t, dir)
	g, err := openCommandDataMigrating(t)
	must(t, err)
	must(t, g.Close())
	cfg, err := loadConfig()
	must(t, err)
	if _, err := markInstance(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, keyring.GoDirName, local.InstanceMarker)); err != nil {
		t.Fatalf("marker in go/: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, local.InstanceMarker)); !os.IsNotExist(err) {
		t.Fatalf("marker beside the 3.3 data: %v", err)
	}
	ad, err := archiveDir(cfg)
	must(t, err)
	if strings.HasPrefix(ad, dir) {
		t.Fatalf("archive folder %s inside DATA_DIR", ad)
	}
	st, err := startMigration(t.Context(), cfg, os.LookupEnv, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("start after the marker: %v", err)
	}
	defer st.Close()
	if st.State != legacy.S2 {
		t.Fatalf("state %s", st.State)
	}
}

// `legacy purge` without --backup-to writes its backup into the backup
// folder of the installation, not next to DATA_DIR, and says when that
// folder is a temporary one.
func TestLegacyPurgeDefaultBackup(t *testing.T) {
	dir := extractGolden(t, "datadir-extended.tar")
	rotationEnv(t, dir)
	g, err := openCommandDataMigrating(t)
	must(t, err)
	must(t, g.Close())
	cfg, err := loadConfig()
	must(t, err)
	ns, err := backupNamespace(cfg)
	must(t, err)
	out := runCLI(t, "legacy", "purge", "--yes")
	if out.Code != 0 || !strings.Contains(out.Stdout, "Backup written and verified: "+ns+string(filepath.Separator)) {
		t.Fatalf("purge: %+v, want the backup in %s", out, ns)
	}
	if within(os.TempDir(), ns) != strings.Contains(out.Stdout, "temporary folder") {
		t.Fatalf("temporary note: %q", out.Stdout)
	}
	if beside, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), "webssh-backup-*.tar")); len(beside) != 0 {
		t.Fatalf("backup next to DATA_DIR: %v", beside)
	}
}

func TestTemporaryNote(t *testing.T) {
	cfg := config.Config{DataDir: filepath.Join(os.TempDir(), "data")}
	for path, note := range map[string]bool{
		filepath.Join(os.TempDir(), "webssh-backup-operations", "go-instance-x", "a.tar"): true,
		filepath.Join(cfg.DataDir, "backups", "a.tar"):                                    false,
		"/srv/backups/a.tar": false,
	} {
		if got := temporaryNote(cfg, path) != ""; got != note {
			t.Errorf("%s: note %v", path, got)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
