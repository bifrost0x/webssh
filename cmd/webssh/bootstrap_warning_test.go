package main

import (
	"bytes"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/store"
)

// The start warns about BOOTSTRAP_REGISTRATION_ENABLED only while no
// account exists, when it lets the first browser registration become the
// administrator, in one line together with the missing administrator;
// with accounts (a migrated installation) the variable has no effect and
// the start says nothing.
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
	const warning = "variable=BOOTSTRAP_REGISTRATION_ENABLED"
	sys, logs := start()
	if strings.Count(logs, warning) != 1 {
		t.Fatalf("a new installation does not warn once:\n%s", logs)
	}
	for line := range strings.SplitSeq(logs, "\n") {
		if strings.Contains(line, warning) && (!strings.Contains(line, "level=WARN") || !strings.Contains(line, "One-time browser registration")) {
			t.Fatalf("the bootstrap warning is not one line with the reason:\n%s", line)
		}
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

// Every start warns while no account holds administrator rights
// (warn_if_no_admin), also with the bootstrap closed and with managed
// accounts only; an installation with an administrator says nothing.
// With the bootstrap closed and registration open, the warning says that
// registration does not create the administrator.
func TestNoAdministratorWarning(t *testing.T) {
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
	const (
		none      = "No administrator account exists"
		bootstrap = "One-time browser registration is available until the first account is created"
		cli       = "Run webssh create-admin from a trusted host"
	)
	sys, logs := start()
	if strings.Count(logs, none) != 1 || !strings.Contains(logs, bootstrap) {
		t.Fatalf("an unclaimed installation does not warn once:\n%s", logs)
	}
	if err := sys.close(); err != nil {
		t.Fatal(err)
	}
	env["BOOTSTRAP_REGISTRATION_ENABLED"] = "false"
	sys, logs = start()
	if strings.Count(logs, none) != 1 || !strings.Contains(logs, cli) {
		t.Fatalf("a closed bootstrap without accounts does not point to create-admin:\n%s", logs)
	}
	if err := sys.close(); err != nil {
		t.Fatal(err)
	}
	env["REGISTRATION_ENABLED"] = "true"
	sys, logs = start()
	if strings.Count(logs, none) != 1 || !strings.Contains(logs, "Registration refuses every account until one exists") || !strings.Contains(logs, cli) {
		t.Fatalf("open registration with a closed bootstrap and no account does not say that it refuses:\n%s", logs)
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "admin1", Password: "password-admin1"}); err != nil {
		t.Fatal(err)
	}
	if err := sys.close(); err != nil {
		t.Fatal(err)
	}
	sys, logs = start()
	if strings.Contains(logs, none) {
		t.Fatalf("an installation with an administrator warns:\n%s", logs)
	}
	// Only a managed account remains, without administrator rights: the
	// start-up repair promotes local accounts only.
	if err := sys.db.Write(t.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE accounts_users SET is_admin = 0, managed_by = 'ldap'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := sys.close(); err != nil {
		t.Fatal(err)
	}
	sys, logs = start()
	defer sys.close()
	if strings.Count(logs, none) != 1 || !strings.Contains(logs, cli) || !strings.Contains(logs, "registered accounts never become administrators") {
		t.Fatalf("managed accounts without an administrator do not warn:\n%s", logs)
	}
}
