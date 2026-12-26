package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/audit"
)

// The lines a command writes are sealed with the installation's keyring,
// and `audit verify` notices a line that was changed afterwards.
func TestAuditVerify(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	rotationEnv(t, dir)
	if code, _, e := runIn(t, "password-a1\npassword-a1\n", "webssh", "create-admin", "--username", "admin_a"); code != 0 {
		t.Fatal(e)
	}
	out := runCLI(t, "audit", "verify")
	if out.Code != 0 || !strings.Contains(out.Stdout, "The sealed lines are unchanged.") {
		t.Fatalf("verify of an untouched log: %+v", out)
	}
	log := filepath.Join(dir, "logs", audit.FileName)
	raw, err := os.ReadFile(log)
	if err != nil || !bytes.Contains(raw, []byte("admin_a")) {
		t.Fatalf("audit log %q, %v", raw, err)
	}
	if err := os.WriteFile(log, bytes.Replace(raw, []byte("admin_a"), []byte("admin_b"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	out = runCLI(t, "audit", "verify")
	if out.Code != 1 || !strings.Contains(out.Stdout, "Lines without a seal entry") || !strings.Contains(out.Stdout, "First finding: "+audit.FileName+":") {
		t.Fatalf("verify of a changed log: %+v", out)
	}
	// Without the seal nothing vouches for the lines; that is not a pass.
	if err := os.Remove(filepath.Join(dir, "logs", audit.SealFileName)); err != nil {
		t.Fatal(err)
	}
	out = runCLI(t, "audit", "verify")
	if out.Code != 1 || !strings.Contains(out.Stdout, "No line is sealed") {
		t.Fatalf("verify without the seal: %+v", out)
	}
	if out := runCLI(t, "audit"); out.Code != 2 {
		t.Fatalf("audit without a subcommand: %+v", out)
	}
}
