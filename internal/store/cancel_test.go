package store_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/bifrost0x/webssh/internal/store"
)

// A transaction whose context ends while it runs has released its
// connection when Read or Write returns, so that Close right after it
// still switches the database to journal_mode=DELETE. database/sql used
// to roll such a transaction back in the background, and Close then found
// the database locked.
func TestCloseAfterCancelledTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.db")
	for i := range 40 {
		db, err := store.Open(t.Context(), path, store.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.ApplyAll(t.Context(), hostsSchema); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		_ = db.Read(ctx, func(tx *store.Tx) error {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM hosts_profiles`).Scan(&n); err != nil {
				return err
			}
			cancel()
			return nil
		})
		ctx, cancel = context.WithCancel(t.Context())
		err = db.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO hosts_profiles (id, name) VALUES ('x', 'x')`)
			cancel()
			return err
		})
		if err == nil {
			t.Fatal("a write whose context ended was committed")
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close %d: %v", i, err)
		}
	}
}
