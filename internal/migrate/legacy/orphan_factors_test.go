package legacy

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/store"
)

// Factors whose account no longer exists are flagged and left out: a later
// account that gets the same id must not inherit a passkey, a TOTP
// authenticator or recovery codes.
func TestOrphanFactorsAreFlaggedNotMigrated(t *testing.T) {
	dir := copyGolden(t)
	secret := golden.manifest.SecretKey.Value
	const orphan = 998
	token := fernetToken(t, totpPurpose, secret, orphan, []byte("JBSWY3DPEHPK3PXPJBSWY3DPEH"))
	execSQL(t, dir+"/app.db", "PRAGMA foreign_keys=OFF",
		`INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (998, randomblob(32), '2026-11-02 09:00:00.000000')`,
		`INSERT INTO webauthn_credentials (user_id, credential_id, public_key, sign_count, transports, name, created_at)
			SELECT 998, randomblob(16), public_key, 0, transports, 'orphan', created_at FROM webauthn_credentials LIMIT 1`,
		`INSERT INTO totp_authenticators (user_id, label, active, last_accepted_step, encrypted_secret, created_at)
			SELECT 998, label, active, last_accepted_step, '`+token+`', created_at FROM totp_authenticators LIMIT 1`)
	m := migrateSteps(t, dir, secret, StepDeps{AdminUsers: []string{"cfg_admin"}})
	for _, entity := range []string{"E08", "E10", "E11"} {
		r := m.entity(t, entity)
		if r.Read != r.Written+1 || len(r.Flagged) != 1 || r.Flagged[0].UserID != orphan {
			t.Errorf("%s: read %d, written %d, flagged %+v", entity, r.Read, r.Written, r.Flagged)
		}
	}
	for _, table := range []string{"auth_recovery_codes", "webauthn_credentials", "totp_authenticators"} {
		var n int
		err := m.db.Read(t.Context(), func(tx *store.Tx) error {
			return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM `+table+` WHERE user_id = ?`, orphan).Scan(&n)
		})
		if err != nil || n != 0 {
			t.Errorf("%s: %d rows of the missing account, %v", table, n, err)
		}
	}
}
