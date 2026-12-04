package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/migrate/legacy"
)

// archiveDir is the folder for an archive WebSSH names itself: `backup
// create` without --destination and the backup before a secret rotation.
// Both hold the database and usually SECRET_KEY. It is DATA_DIR/backups,
// or the backup folder of this installation below BACKUP_TEMP_DIR
// (go-instance-<hash>) while the 3.3 data is still in DATA_DIR (nothing
// new may be written there then, legacy.SourcePresent) or when the folder
// in DATA_DIR cannot be used. Local sources reach neither: DATA_DIR is
// refused by device and inode and by the instance marker, the backup
// folder by the marker. Releases up to 3.5.2 wrote these archives next to
// DATA_DIR, where a source over the parent folder could read them.
func archiveDir(cfg config.Config) (string, error) {
	var errs []error
	present, err := legacy.SourcePresent(cfg.DataDir)
	if err != nil {
		errs = append(errs, err)
	}
	if err == nil && !present {
		dir := filepath.Join(cfg.DataDir, keyring.BackupsDirName)
		err := privateDir(dir)
		if err == nil {
			return dir, nil
		}
		errs = append(errs, err)
	}
	ns, err := backupNamespace(cfg)
	if err == nil {
		err = privateDir(ns)
	}
	if err != nil {
		return "", fmt.Errorf("no folder for the archive: %w", errors.Join(append(errs, err)...))
	}
	return ns, nil
}

// privateDir creates dir with mode 0700, or makes an existing one 0700;
// a link or anything but a directory under its name is refused.
func privateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chmod(dir, 0o700) // #nosec G302 -- a directory needs the search bit; 0700 is owner-only
}

// temporaryNote warns about an archive outside DATA_DIR below the
// temporary folder of the system, as with the default BACKUP_TEMP_DIR
// (/tmp/webssh-backup-operations), which a restart may clear.
func temporaryNote(cfg config.Config, path string) string {
	if within(cfg.DataDir, path) || !within(os.TempDir(), path) {
		return ""
	}
	return "It lies in a temporary folder (BACKUP_TEMP_DIR); move it somewhere safe before the host restarts.\n"
}

// within reports whether path lies below dir.
func within(dir, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
