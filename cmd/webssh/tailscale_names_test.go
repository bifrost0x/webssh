package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// TAILSCALE_SSH_ALLOWED_WEBSSH_USERS grants Tailscale SSH to whatever
// account carries a listed name. Self-registration therefore refuses the
// names, case-folded; an administrator and LDAP provisioning may still
// create the account, and so may GitHub sign-in that is limited to
// organizations, which gets the list (grantedNames). The start warns
// about listed names without one.
func TestTailscaleAllowlistNamesAreReserved(t *testing.T) {
	sys, ts := openTestSystem(t, map[string]string{
		"REGISTRATION_ENABLED":               "true",
		"TAILSCALE_SSH_ENABLED":              "true",
		"TAILSCALE_SSH_ALLOWED_WEBSSH_USERS": "operator,deploy,Dir.User,gh_user",
		"TAILSCALE_SSH_ALLOWED_TARGETS":      "100.64.0.10",
		"TAILSCALE_SSH_ALLOWED_REMOTE_USERS": "deploy",
	})
	signUp(t, ts.URL, "admin1", "first-password-1")
	for _, name := range []string{"operator", "Operator"} {
		_, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: name, Password: "operator-password-1", NotFirst: true})
		if !fault.Is(err, fault.InvalidValue) || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("self-registration of the listed name %q: %v", name, err)
		}
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "unlisted", Password: "unlisted-password-1", NotFirst: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "operator", Password: "operator-password-1", ByAdmin: true}); err != nil {
		t.Fatalf("administrator creation: %v", err)
	}

	for name, manager := range map[string]string{"Dir.User": "ldap", "gh_user": "github"} {
		err := sys.db.Write(t.Context(), func(tx *store.Tx) error {
			_, err := sys.accounts.ProvisionTx(t.Context(), tx, name, manager)
			return err
		})
		if err != nil {
			t.Fatalf("%s provisioning of the listed name %q: %v", manager, name, err)
		}
	}

	if by, ok := grantedNames(sys)("GH_USER"); !ok || by != tailscaleUsersVariable {
		t.Fatalf("GitHub sign-in does not get the listed names: %q %v", by, ok)
	}
	if _, ok := grantedNames(sys)("unlisted"); ok {
		t.Fatal("GitHub sign-in reserves an unlisted name")
	}

	var logs bytes.Buffer
	sys.log = slog.New(slog.NewTextHandler(&logs, nil))
	warnTailscaleNames(t.Context(), sys)
	out := logs.String()
	if !strings.Contains(out, "user=deploy") || strings.Contains(out, "user=operator") || strings.Count(out, "level=WARN") != 1 {
		t.Fatalf("start-up warning about listed names without an account:\n%s", out)
	}
}
