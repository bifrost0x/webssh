package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/bifrost0x/webssh/internal/backup"
	"github.com/bifrost0x/webssh/internal/store"
)

// A restored database keeps no short-lived sign-in state: a passkey
// sign-in challenge or a GitHub sign-in flight carried by the archive is
// not bound to an account generation and could otherwise be completed
// after the restore.
func TestRestoreClearsTransientSignInState(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "staged.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.ApplyAll(t.Context(), schemas()...); err != nil {
		t.Fatal(err)
	}
	mac := bytes.Repeat([]byte{7}, 32)
	if err := db.Write(t.Context(), func(tx *store.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO webauthn_challenges
			(purpose, binding_hash, sealed_challenge, created_at, expires_at) VALUES ('login', ?, x'00', 1, 9999999999)`, mac); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO authgithub_flights
			(state_mac, binding_mac, purpose, verifier, continuation, config_generation, issued_us, expires_us)
			VALUES (?, ?, 'login', 'v', '/', 1, 1, 9999999999999999)`, mac, mac)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(t.Context(), `INSERT INTO settings_app (key, value, source, rule, updated_us)
			VALUES ('registration_environment', 'false', 'admin', '', 1)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(t.Context(), func(tx *store.Tx) error {
		return restorePrepare(nil)(t.Context(), tx, backup.Prepared{KeyID: "k1"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Read(t.Context(), func(tx *store.Tx) error {
		for _, table := range restoreTransientTables {
			var n int
			if err := tx.QueryRowContext(t.Context(), `SELECT count(*) FROM "`+table+`"`).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("%s keeps %d rows after the restore", table, n)
			}
		}
		var n int
		if err := tx.QueryRowContext(t.Context(), `SELECT count(*) FROM settings_app WHERE key = 'registration_environment'`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Error("the restore keeps the REGISTRATION_ENABLED value of the last start")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
