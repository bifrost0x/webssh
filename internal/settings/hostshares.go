package settings

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"errors"

	"github.com/bifrost0x/webssh/internal/store"
)

// keyHostShares holds the hosts an account shares (internal/sharing owns
// the format). It is a row of settings_user, so that the shares go with
// the account and a release without host sharing keeps them unread.
const keyHostShares = "host_shares"

// HostShares returns the stored shares by the account that gave them.
func (s *Service) HostShares(ctx context.Context) (map[int64]jsontext.Value, error) {
	out := map[int64]jsontext.Value{}
	err := s.db.Read(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT user_id, value FROM settings_user WHERE key = ?`, keyHostShares)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var owner int64
			var value string
			if err := rows.Scan(&owner, &value); err != nil {
				return err
			}
			out[owner] = jsontext.Value(value)
		}
		return rows.Err()
	})
	return out, storageFault(err)
}

// ChangeHostShares replaces the shares of owner with what change returns
// for the stored value (nil without one), in one transaction.
func (s *Service) ChangeHostShares(ctx context.Context, owner int64, change func(jsontext.Value) (jsontext.Value, error)) error {
	return storageFault(s.db.Write(ctx, func(tx *store.Tx) error {
		var stored jsontext.Value
		var value string
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings_user WHERE user_id = ? AND key = ?`, owner, keyHostShares).Scan(&value)
		switch {
		case err == nil:
			stored = jsontext.Value(value)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		next, err := change(stored)
		if err != nil {
			return err
		}
		return putUser(ctx, tx, owner, keyHostShares, next)
	}))
}

// EndHostSharesTx removes every share of owner and returns how many there
// were.
func EndHostSharesTx(ctx context.Context, tx *store.Tx, owner int64) (int, error) {
	var ended int
	err := tx.QueryRowContext(ctx, `DELETE FROM settings_user WHERE user_id = ? AND key = ?
RETURNING json_array_length(value)`, owner, keyHostShares).Scan(&ended)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return ended, storageFault(err)
}
