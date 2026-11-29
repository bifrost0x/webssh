package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/otp"
	"github.com/bifrost0x/webssh/internal/store"
)

// goldenTOTP is the authenticator secret of the golden totp_user.
const goldenTOTP = "FMXRWAVDZQ263ZYQ4K46DX32PZ6ZS4DV"

// A Python backup restores on a new 3.4 installation whose own SECRET_KEY
// is another one in DATA_DIR/secret_key, as with the Python release (U101):
// the archive's data/secret_key replaces the installation's, every
// secret of the archive opens afterwards and the accounts sign in. The
// format 1 archive of 8c41517 has no data/secret_key and no sealed
// records; it keeps the installation's key, as Python did.
func TestPythonBackupOnAnotherHostBringsItsSecret(t *testing.T) {
	passwords := migrationPasswords(t)
	cases := []struct {
		name, archive    string
		recovery, sealed bool
	}{
		{"export v2", filepath.Join(goldenBackups, "export.zip"), false, true},
		{"recovery snapshot v2", filepath.Join(goldenBackups, "online-recovery-snapshot.zip"), true, true},
		{"v1 from 8c41517", filepath.Join(goldenLegacyDir, "backups", "backup-v1-8c41517.zip"), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostB := filepath.Join(t.TempDir(), "host-b")
			rotationEnv(t, hostB)
			if code, _, e := runIn(t, "password-b1\npassword-b1\n", "webssh", "create-admin", "--username", "admin_b"); code != 0 {
				t.Fatal(e)
			}
			archiveSecret, secretB := fixtureSecret(t), readSecret(t, hostB)
			if secretB == archiveSecret {
				t.Fatal("host B was set up with the secret of the archive")
			}
			want := secretB
			if tc.sealed {
				want = archiveSecret
			}
			argv := []string{"backup", "restore", tc.archive, "--confirm-offline"}
			if tc.recovery {
				argv = append(argv, "--recovery-snapshot")
			}
			if out := runCLI(t, argv...); out.Code != 0 {
				t.Fatalf("restore on host B: %+v", out)
			}
			if readSecret(t, hostB) != want {
				t.Fatal("host B does not use the expected SECRET_KEY")
			}
			got := secrets(t)
			if tc.sealed && got["totp 1"] != goldenTOTP {
				t.Errorf("the TOTP secret does not open on host B: %q", got["totp 1"])
			}
			keys := 0
			for k := range got {
				if strings.HasPrefix(k, "key ") {
					keys++
				}
			}
			if tc.sealed && tc.recovery != (keys > 0) {
				t.Errorf("%d SSH keys restored (recovery snapshot %v)", keys, tc.recovery)
			}
			if names := storedUsernames(t); strings.Contains(strings.Join(names, ","), "admin_b") {
				t.Fatalf("an account of host B survived the restore: %v", names)
			}
			db, err := store.Open(t.Context(), filepath.Join(hostB, keyring.GoDirName, keyring.DatabaseName), store.Options{})
			if err != nil {
				t.Fatal(err)
			}
			signInMigrated(t, db, passwords)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if st := nextState(t); st != "S2" {
				t.Fatalf("next start: %s, want S2", st)
			}
		})
	}
}

// The online restore of a Python backup on a new installation with its
// own SECRET_KEY, as an upgrade test did it: after the restart the
// installation runs with the archive's key and the golden TOTP account
// signs in with password and code.
func TestOnlinePythonRestoreOnAnotherHostKeepsSignInAndTOTP(t *testing.T) {
	env := hostEnv(t)
	sys, ts, stop := openEnv(t, env)
	const pw = "admin-password-b1"
	admin := signUp(t, ts.URL, "admin_b", pw)
	archiveSecret := fixtureSecret(t)
	if readSecret(t, env["DATA_DIR"]) == archiveSecret {
		t.Fatal("the installation was set up with the secret of the archive")
	}
	onlineRestore(t, sys, ts.URL, admin, pw, filepath.Join(goldenBackups, "online.zip"))
	stop()

	sys, ts, _ = openEnv(t, env)
	if got := readSecret(t, env["DATA_DIR"]); got != archiveSecret || string(sys.cfg.SecretKey.Bytes()) != archiveSecret {
		t.Fatal("the installation does not run with the SECRET_KEY of the archive")
	}
	key, err := otp.DecodeSecret(goldenTOTP)
	if err != nil {
		t.Fatal(err)
	}
	c := signInTOTP(t, ts.URL, "totp_user", migrationPasswords(t)["totp_user"], key)
	if resp, page := get(t, c, ts.URL+"/security"); resp.StatusCode != http.StatusOK || !csrfMeta.MatchString(page) {
		t.Fatalf("the golden TOTP account is not signed in: %d", resp.StatusCode)
	}
	resp, st := get(t, c, ts.URL+"/admin/api/backups/restore/status")
	if resp.StatusCode == http.StatusOK && decode(t, st)["state"] == "failed" {
		t.Fatalf("restore status: %s", st)
	}
}

// onlineRestore uploads archive through the administration, restores it
// and waits for the restart the restore asks for.
func onlineRestore(t *testing.T, sys *system, base string, admin *http.Client, pw, archive string) {
	t.Helper()
	raw, err := os.ReadFile(archive) // #nosec G304 -- test data
	if err != nil {
		t.Fatal(err)
	}
	code, body := rawPost(t, admin, base, "/admin/api/backups/upload", raw, adminGrant(t, admin, base, "backup.upload", "upload", pw))
	if code != http.StatusAccepted {
		t.Fatalf("upload: %d %s", code, body)
	}
	up := decode(t, string(body))["operation_id"].(string)
	waitStatus(t, admin, base, up, "verified")
	status, reply := apiCall(t, admin, base, http.MethodPost, "/admin/api/backups/"+up+"/restore/prepare",
		map[string]any{"acknowledge_sensitive_restore": true}, adminGrant(t, admin, base, "backup.restore_prepare", up, pw))
	if status != http.StatusOK {
		t.Fatalf("prepare: %d %s", status, reply)
	}
	token := decode(t, reply)["confirmation_token"].(string)
	status, reply = apiCall(t, admin, base, http.MethodPost, "/admin/api/backups/"+up+"/restore",
		map[string]any{"confirmation_token": token, "confirmation_phrase": "RESTORE", "confirm_destructive_restore": true},
		adminGrant(t, admin, base, "backup.restore", up, pw))
	if status != http.StatusAccepted {
		t.Fatalf("restore: %d %s", status, reply)
	}
	select {
	case <-sys.restart:
	case <-time.After(60 * time.Second):
		t.Fatal("no restart requested")
	}
}

// A restore that fails names its cause in the restore status the
// administration shows, not only the bare failure: a Python archive whose
// data/secret_key does not open its records.
func TestOnlinePythonRestoreFailureNamesTheCause(t *testing.T) {
	env := hostEnv(t)
	sys, ts, stop := openEnv(t, env)
	const pw = "admin-password-b1"
	admin := signUp(t, ts.URL, "admin_b", pw)
	secret := readSecret(t, env["DATA_DIR"])
	onlineRestore(t, sys, ts.URL, admin, pw, filepath.Join(goldenLegacyDir, "backups", "outdated-secret-key.zip"))
	stop()

	sys, ts, _ = openEnv(t, env)
	if readSecret(t, env["DATA_DIR"]) != secret || string(sys.cfg.SecretKey.Bytes()) != secret {
		t.Fatal("a failed restore changed SECRET_KEY")
	}
	c := signIn(t, ts.URL, "admin_b", pw)
	resp, st := get(t, c, ts.URL+"/admin/api/backups/restore/status")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restore status: %d %s", resp.StatusCode, st)
	}
	rec := decode(t, st)
	msg, _ := rec["message"].(string)
	if rec["state"] != "failed" || !strings.Contains(msg, "SECRET_KEY does not match the stored data") || !strings.Contains(msg, "secret_key_mismatch") {
		t.Fatalf("restore status: %s", st)
	}
}
