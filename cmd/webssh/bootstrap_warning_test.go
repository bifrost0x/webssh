package main

import (
	"bytes"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/accounts"
)

// The start warns about BOOTSTRAP_REGISTRATION_ENABLED only while no
// account exists, when it lets the first browser registration become the
// administrator; with accounts (a migrated installation, the upgrade
// test's B3) the variable has no effect and the start says nothing.
func TestBootstrapRegistrationWarningOnlyWithoutAccounts(t *testing.T) {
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
	const warning = "BOOTSTRAP_REGISTRATION_ENABLED permits one browser-created administrator while no user account exists"
	sys, logs := start()
	if strings.Count(logs, warning) != 1 {
		t.Fatalf("a new installation does not warn once:\n%s", logs)
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "admin1", Password: "password-admin1"}); err != nil {
		t.Fatal(err)
	}
	if err := sys.close(); err != nil {
		t.Fatal(err)
	}
	sys, logs = start()
	defer sys.close()
	if strings.Contains(logs, "BOOTSTRAP_REGISTRATION_ENABLED") {
		t.Fatalf("an installation with accounts warns:\n%s", logs)
	}
}
