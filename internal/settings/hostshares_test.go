package settings

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/store"
)

func TestEndHostSharesTx(t *testing.T) {
	_, db := newService(t, Environment{})
	for value, want := range map[string]int{`[{"id":"a"},{"id":"b"}]`: 2, `[]`: 0, `{}`: 0, ``: 0} {
		err := db.Write(t.Context(), func(tx *store.Tx) error {
			if value != "" {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO settings_user (user_id, key, value) VALUES (1, ?, ?)`, keyHostShares, value); err != nil {
					return err
				}
			}
			if got, err := EndHostSharesTx(t.Context(), tx, 1); err != nil || got != want {
				t.Errorf("%q: %d, %v, want %d", value, got, err, want)
			}
			var left int
			if err := tx.QueryRowContext(t.Context(), `SELECT count(*) FROM settings_user WHERE key = ?`, keyHostShares).Scan(&left); err != nil || left != 0 {
				t.Errorf("%q: %d rows left, %v", value, left, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
