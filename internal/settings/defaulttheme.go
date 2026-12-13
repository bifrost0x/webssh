package settings

import (
	"context"

	"github.com/bifrost0x/webssh/internal/store"
)

// previousDefaultTheme was the default theme up to 3.5.7.
const previousDefaultTheme = "glass"

// keyDefaultTheme records in settings_app which default theme
// AdoptDefaultTheme has brought the accounts to.
const keyDefaultTheme = "default_theme"

// AdoptDefaultTheme moves the accounts that use the previous default theme
// to DefaultTheme, once per database, and reports how many had it stored.
// Accounts without a stored theme follow the default on their own. Any
// other theme, and a custom theme in use, stays, and so does the previous
// default when an account chooses it later.
//
// This is not a schema migration: a release refuses a database with a
// migration it does not know, and 3.5.7 must still start on this one.
func (s *Service) AdoptDefaultTheme(ctx context.Context) (int64, error) {
	adopted := func(rows map[string]appRow) bool { _, ok := rows[keyDefaultTheme]; return ok }
	var done bool
	if err := s.db.Read(ctx, func(tx *store.Tx) error {
		rows, err := readApp(ctx, tx)
		done = adopted(rows)
		return err
	}); err != nil || done {
		return 0, storageFault(err)
	}
	var moved int64
	err := s.db.Write(ctx, func(tx *store.Tx) error {
		rows, err := readApp(ctx, tx)
		if err != nil || adopted(rows) {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM settings_user WHERE key = ? AND value = ?
AND user_id NOT IN (SELECT user_id FROM settings_user WHERE key = ? AND value <> '""')`,
			keyTheme, string(marshalValue(previousDefaultTheme)), keyCustomTheme)
		if err != nil {
			return err
		}
		if moved, err = res.RowsAffected(); err != nil {
			return err
		}
		return putApp(ctx, tx, keyDefaultTheme, marshalValue(DefaultTheme), SourceAdmin, "", s.now().UnixMicro())
	})
	if err != nil {
		return 0, storageFault(err)
	}
	return moved, nil
}
