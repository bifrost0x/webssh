package legacy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bifrost0x/webssh/internal/store"
)

// AddBackupState registers the steps of the area "backup": the
// Python backup operations below BACKUP_TEMP_DIR (E39) and the restore
// status beside them (A10). Both
// stay where they are and are not taken over: Go keeps its own operations and restore journal, a
// restore of `rollback.zip` or `*-pre-rotation-*.zip` goes through the
// restore of Python backups (5.6), and an unfinished Python restore has
// already stopped the migration (A10, restorestatus.go).
func AddBackupState(r *Registry, backupTempDir string) error {
	return errors.Join(r.Add(GroupInventory, func() Step {
		return &backupStateStep{entity: "E39", count: func(src *Source) (int, error) { return backupOperations(backupTempDir, src) },
			note: "Python backup operations below BACKUP_TEMP_DIR stay there and are not taken over; " +
				"a rollback or pre-rotation archive among them can be restored with `webssh backup restore --recovery-snapshot`"}
	}), r.Add(GroupInventory, func() Step {
		return &backupStateStep{entity: "A10", count: func(src *Source) (int, error) { return restoreStatusFiles(backupTempDir, src) },
			note: "the finished Python restore status in BACKUP_TEMP_DIR is not taken over; Go keeps its own restore journal"}
	}))
}

// backupStateStep reads how many entries of entity the legacy side has;
// it writes nothing and verifies nothing, because nothing is taken over.
type backupStateStep struct {
	entity string
	count  func(src *Source) (int, error)
	note   string
	n      int
}

func (s *backupStateStep) Entity() string { return s.entity }

func (*backupStateStep) Version() int { return 1 }

func (s *backupStateStep) Read(_ context.Context, src *Source) error {
	n, err := s.count(src)
	if err != nil {
		return fmt.Errorf("legacy: count %s: %w", s.entity, err)
	}
	s.n = n
	return nil
}

func (*backupStateStep) Write(context.Context, *store.Tx, Sealer) error { return nil }

func (*backupStateStep) Verify(context.Context, *store.Tx, Opener) error { return nil }

func (s *backupStateStep) Report() StepReport {
	r := StepReport{Entity: s.entity, Version: 1, Read: s.n}
	if s.n > 0 {
		r.Notes = []string{s.note}
	}
	return r
}

// backupOperations counts the entries of this installation's namespace
// below BACKUP_TEMP_DIR (operations, snapshots, restore leftovers).
func backupOperations(backupTempDir string, src *Source) (int, error) {
	ns, ok := backupNamespace(backupTempDir, src)
	if !ok {
		return 0, nil
	}
	entries, err := os.ReadDir(ns)
	if err != nil {
		return 0, nil //nolint:nilerr // a missing or unreadable namespace holds nothing to count
	}
	return len(entries), nil
}

// restoreStatusFiles is 1 when the namespace holds a restore status file.
// An unfinished restore has already stopped the migration (A10).
func restoreStatusFiles(backupTempDir string, src *Source) (int, error) {
	ns, ok := backupNamespace(backupTempDir, src)
	if !ok {
		return 0, nil
	}
	if _, err := os.Lstat(filepath.Join(ns, "restore-status.json")); err == nil {
		return 1, nil
	}
	return 0, nil
}

func backupNamespace(backupTempDir string, src *Source) (string, bool) {
	if backupTempDir == "" {
		return "", false
	}
	ns, err := BackupNamespace(backupTempDir, src.root.Name())
	return ns, err == nil
}
