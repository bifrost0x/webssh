package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bifrost0x/webssh/internal/keyring"
)

// Empty marker files in the staging directory. The files moved so far do
// not tell whether an activation or its rollback was interrupted, nor
// whether the installation had a database, so both are recorded before
// the first move.
const (
	activatingPrefix  = "activating-"
	rollingBackPrefix = "rolling-back-"
	replacesDatabase  = "existing"
	firstDatabase     = "none"
)

// markActivation records whether the activation replaces a database. An
// activation that an earlier release started has no marker, and the files
// it moved have to tell: only a rollback sets the restored database aside.
func markActivation(goDir, dir string) error {
	for _, kind := range []string{replacesDatabase, firstDatabase} {
		if exists(filepath.Join(dir, activatingPrefix+kind)) {
			return nil
		}
	}
	live, prev := exists(filepath.Join(goDir, keyring.DatabaseName)), exists(filepath.Join(dir, previousDBName))
	prefix, kind := activatingPrefix, firstDatabase
	switch {
	case exists(filepath.Join(dir, failedDBName)):
		prefix = rollingBackPrefix
		if live || prev {
			kind = replacesDatabase
		}
	case prev, live:
		// Without a staged database the live one may be the restored one of
		// an installation that had none; it is kept rather than lost.
		kind = replacesDatabase
	}
	if err := writePrivate(filepath.Join(dir, prefix+kind), nil); err != nil {
		return fmt.Errorf("backup: record the start of the activation: %w", err)
	}
	return nil
}

// keepCopy stores what a rollback puts back. The copy gets its name only
// once it is complete: a later attempt trusts a copy that exists.
func keepCopy(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := removeIfPresent(tmp); err != nil {
		return err
	}
	if err := writePrivate(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func rollingBack(dir string) bool {
	return exists(filepath.Join(dir, rollingBackPrefix+replacesDatabase)) || exists(filepath.Join(dir, rollingBackPrefix+firstDatabase))
}

// markRollback turns the marker of the activation into the one of its
// rollback, after which no start applies the restore again. It reports
// whether the installation had a database.
func markRollback(dir string) (hadDatabase bool, err error) {
	for _, kind := range []string{replacesDatabase, firstDatabase} {
		marker := filepath.Join(dir, rollingBackPrefix+kind)
		if !exists(marker) {
			started := filepath.Join(dir, activatingPrefix+kind)
			if !exists(started) {
				continue
			}
			if err := os.Rename(started, marker); err != nil {
				return false, fmt.Errorf("backup: record the start of the rollback: %w", err)
			}
		}
		return kind == replacesDatabase, syncDir(dir)
	}
	return false, errors.New("backup: the staging directory has no activation marker")
}

// rollback puts back the previous database and material of an activation
// that failed. It can be repeated after an interruption at any point.
func rollback(dataDir, goDir string, j *Journal, hadDatabase bool, point func(string)) error {
	db := filepath.Join(goDir, keyring.DatabaseName)
	dir := filepath.Join(goDir, j.Staged)
	prev := filepath.Join(dir, previousDBName)
	// The database in place is the restored one while the previous one is
	// still set aside, or when there was none.
	if exists(db) && (exists(prev) || !hadDatabase) {
		if err := os.Rename(db, filepath.Join(dir, failedDBName)); err != nil {
			return err
		}
		if err := errors.Join(syncDir(dir), syncDir(goDir)); err != nil {
			return err
		}
		point(PointRestoredAside)
	}
	if exists(prev) {
		if err := os.Rename(prev, db); err != nil {
			return fmt.Errorf("backup: put back the previous database: %w", err)
		}
		if err := syncDir(goDir); err != nil {
			return err
		}
		point(PointDatabaseBack)
	}
	// The side files may have been set aside without the database.
	for _, s := range sideSuffixes {
		if exists(prev + s) {
			if err := os.Rename(prev+s, db+s); err != nil {
				return fmt.Errorf("backup: put back %s: %w", db+s, err)
			}
		}
	}
	if err := errors.Join(syncDir(goDir), syncDir(dir)); err != nil {
		return err
	}
	if hadDatabase && !exists(db) {
		return errors.New("backup: the previous database is missing")
	}
	if prev := filepath.Join(dir, previousSecretName); j.Secret && exists(prev) {
		secret, err := readSecretFile(prev)
		if err != nil || secret == nil {
			return errors.Join(errors.New("backup: the previous SECRET_KEY is unreadable"), err)
		}
		if err := installSecretFile(filepath.Join(dataDir, secretFileName), secret); err != nil {
			return err
		}
	}
	if j.PreviousMaterial != "" && exists(j.PreviousMaterial) {
		material, err := keyring.ReadMaterialFile(j.PreviousMaterial)
		if err != nil || material == nil {
			return errors.Join(errors.New("backup: the previous material is unreadable"), err)
		}
		if err := keyring.InstallMaterial(dataDir, j.MaterialPath, material); err != nil {
			return err
		}
	}
	return nil
}
