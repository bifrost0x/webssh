package main

import (
	"bytes"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/store"
)

// With LDAP off, the start names the schedules of LDAP accounts that keep
// running; paused ones and those of local or locked accounts do not count.
func TestStartNamesSchedulesOfDirectoryAccounts(t *testing.T) {
	env := backupEnv(t)
	start := func() (*system, string) {
		t.Helper()
		var logs bytes.Buffer
		sys, err := openSystem(t.Context(), bootInput{lookup: lookupMap(maps.Clone(env)), log: slog.New(slog.NewTextHandler(&logs, nil)),
			stopping: func() bool { return false }, fastHashing: true})
		if err != nil {
			t.Fatal(err)
		}
		return sys, logs.String()
	}
	const warning = "schedules of LDAP accounts keep running"
	sys, logs := start()
	if strings.Contains(logs, warning) {
		t.Fatalf("a new installation warns:\n%s", logs)
	}
	err := sys.db.Write(t.Context(), func(tx *store.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO accounts_users (id, username, incarnation, history_generation, managed_by, is_locked)
			VALUES (50, 'dir1', 'a', 'a', 'ldap', 0), (51, 'dir2', 'b', 'b', 'ldap', 1), (52, 'local1', 'c', 'c', '', 0)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO automation_schedules
			(id, user_id, revision, enabled, cron, timezone, next_at, last_status, approval) VALUES
			('s1', 50, 1, 1, '0 3 * * *', 'UTC', 9e9, '', '{}'), ('s2', 50, 1, 1, '0 4 * * *', 'UTC', 9e9, '', '{}'),
			('s3', 50, 1, 0, '0 5 * * *', 'UTC', 9e9, '', '{}'), ('s4', 51, 1, 1, '0 3 * * *', 'UTC', 9e9, '', '{}'),
			('s5', 52, 1, 1, '0 3 * * *', 'UTC', 9e9, '', '{}')`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.close(); err != nil {
		t.Fatal(err)
	}
	sys, logs = start()
	defer sys.close()
	if strings.Count(logs, warning) != 1 || !strings.Contains(logs, "accounts=1 schedules=2") {
		t.Fatalf("the start does not name the schedules:\n%s", logs)
	}
}
