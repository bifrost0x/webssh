package backup

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type stopCause struct{ code, message string }

func (s stopCause) Error() string {
	return "migration stopped (" + s.code + "): " + s.message + ": /data/app.db"
}
func (s stopCause) RestoreCause() (string, string) { return s.code, s.message }

// The restore journal names the cause of a failure in words (an upgrade test
// showed only the bare failure) and keeps the wrapped detail
// in the log.
func TestRestoreFailureNamesTheCause(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, code, want string
		err              error
	}{
		{"secret", "secret_key_mismatch", "another SECRET_KEY", fmt.Errorf("verify: %w", ErrSecretMismatch)},
		{"key id", "secret_key_mismatch", "another SECRET_KEY", ErrKeyMismatch},
		{"migration stop", "migration_verification_failed", ": the migrated data does not match the legacy data (migration_verification_failed)",
			fmt.Errorf("stage: %w", stopCause{"migration_verification_failed", "the migrated data does not match the legacy data"})},
		{"newer release", "backup_incompatible", "newer WebSSH release", ErrIncompatible},
		{"damaged", "backup_invalid", "damaged or not a WebSSH backup", fmt.Errorf("%w: bad member", ErrInvalid)},
		{"other", "restore_failed", "server log", errors.New("disk full")},
	}
	for _, tc := range cases {
		code, msg := restoreFailure(tc.err)
		if code != tc.code || !strings.HasPrefix(msg, failedPrefix) || !strings.Contains(msg, tc.want) {
			t.Errorf("%s: %q %q", tc.name, code, msg)
		}
		if len(msg) > maxMessage {
			t.Errorf("%s: %d bytes do not fit the journal", tc.name, len(msg))
		}
		if strings.Contains(msg, "/data") || strings.Contains(msg, "disk full") || strings.Contains(msg, "bad member") {
			t.Errorf("%s: the message carries the error detail: %q", tc.name, msg)
		}
	}
}

// Fail writes that code and message to the journal the status reads.
func TestFailRecordsTheCause(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := Fail(dir, "op_1", stopCause{"secret_key_mismatch", "SECRET_KEY does not match the stored data"}, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	j, err := ReadJournal(dir)
	if err != nil || j == nil {
		t.Fatalf("journal: %v", err)
	}
	if j.Code != "secret_key_mismatch" || !strings.Contains(j.Message, "SECRET_KEY does not match the stored data") {
		t.Fatalf("journal %+v", j)
	}
}

// A long cause is cut between two characters: the journal must be written
// and read whatever the cause says.
func TestFailBoundsTheMessage(t *testing.T) {
	t.Parallel()
	for pad := range 4 {
		dir := t.TempDir()
		cause := strings.Repeat("x", pad) + strings.Repeat("€", 200) + "\xff"
		if err := Fail(dir, "op_1", stopCause{"restore_failed", cause}, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
		j, err := ReadJournal(dir)
		if err != nil || j.State != RestoreFailed || !strings.HasSuffix(j.Message, "€…") || len(j.Message) > maxMessage {
			t.Fatalf("pad %d: journal %+v %v", pad, j, err)
		}
	}
}
