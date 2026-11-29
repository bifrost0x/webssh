package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bifrost0x/webssh/internal/keyring"
)

// stageLegacy migrates a Python archive into the staging directory. The
// key rule is that of a Go archive (OP1-1, RS4-01): an archive whose
// data/secret_key differs from the active SECRET_KEY brings that key when
// the installation adopts keys (AdoptSecret, no legacy data beside Go), as
// the Python release restored the archive's file; beside legacy data its
// secrets are resealed under the active ring and DATA_DIR/secret_key
// stays. SECRET_KEY from the environment wins, as at Python's next start.
func stageLegacy(ctx context.Context, in *Installation, req StageRequest, f *os.File, size int64, st Staged) (Staged, error) {
	if in.Legacy == nil || in.Material == nil || in.Work == "" {
		return st, errors.New("backup: this installation cannot restore Python backups (no keyring yet; start WebSSH once)")
	}
	ring, err := keyring.Open(in.SecretKey, in.Material)
	if err != nil {
		return st, fmt.Errorf("backup: open the keyring: %w", err)
	}
	work, err := os.MkdirTemp(in.Work, "legacy-")
	if err != nil {
		return st, fmt.Errorf("backup: create the extraction directory: %w", err)
	}
	defer os.RemoveAll(work)
	keep := req.RecoverySnapshot && !req.Portable
	out, err := in.Legacy.RestoreLegacy(ctx, LegacyRestore{Archive: f, Size: size, Staging: work, Limits: in.Limits,
		SecretKey: in.SecretKey, EnvironmentSecret: in.EnvironmentSecret, Ring: ring,
		AdoptSecret: in.AdoptSecret && !in.KeepSecret, Material: in.Material, RecoverySnapshot: keep, RestoredAt: in.now()})
	if err != nil {
		return st, err
	}
	if err := moveFile(out.Database, filepath.Join(st.Dir, keyring.DatabaseName)); err != nil {
		return st, fmt.Errorf("backup: stage the migrated database: %w", err)
	}
	if err := writePrivate(filepath.Join(st.Dir, stagedReportName), []byte(out.Report)); err != nil {
		return st, fmt.Errorf("backup: stage the migration report: %w", err)
	}
	st.Kind, st.KeyID, st.Export, st.Report = out.Kind, ring.KeyID(), !keep, out.Report
	if out.KeyID != "" {
		st.KeyID = out.KeyID
	}
	if out.Secret != nil {
		if err := checkSecret(out.Secret); err != nil {
			return st, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if err := keepReplacedKeys(in, true); err != nil {
			return st, err
		}
		st.Secret = true
		if err := writePrivate(filepath.Join(st.Dir, stagedSecretName), out.Secret); err != nil {
			return st, fmt.Errorf("backup: stage the SECRET_KEY: %w", err)
		}
	}
	return st, nil
}
