package main

import (
	"context"
	"fmt"

	"github.com/bifrost0x/webssh/internal/store"
)

// restoreTransientTables hold short-lived sign-in and confirmation state:
// pending second factors, step-up intents and grants, passkey challenges,
// GitHub sign-in and link flights, TOTP enrolments and one-use factor
// bootstrap codes. A restore deletes them all, like the Python release's
// restore_sanitizer, so nothing an archive carries can be replayed,
// whether or not a row is bound to an account generation. Sessions are
// ended by session.ResetTx.
var restoreTransientTables = []string{
	"auth_factor_bootstrap",
	"auth_pending",
	"authgithub_flights",
	"stepup_grants",
	"stepup_intents",
	"totp_enrollments",
	"webauthn_challenges",
}

// purgeTransientTx empties restoreTransientTables in the staged database.
// Every table belongs to the current schemas, so a missing one is an
// error rather than a silent skip.
func purgeTransientTx(ctx context.Context, tx *store.Tx) error {
	for _, table := range restoreTransientTables {
		if _, err := tx.ExecContext(ctx, `DELETE FROM "`+table+`"`); err != nil {
			return fmt.Errorf("restore: clear %s: %w", table, err)
		}
	}
	return nil
}
