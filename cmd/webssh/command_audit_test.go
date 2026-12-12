package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/keyring"
)

// A command beside the running server must not rotate the audit log: the
// server keeps the file open and would go on writing to the rotated copy.
func TestCommandAuditNeverRotates(t *testing.T) {
	cfg := config.Config{DataDir: t.TempDir()}
	cfg.Audit.LogMaxBytes, cfg.Audit.BackupCount = 64, 3
	logs := filepath.Join(cfg.DataDir, keyring.LogsDirName)
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	full := bytes.Repeat([]byte("x"), 60)
	if err := os.WriteFile(filepath.Join(logs, audit.FileName), append(full, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := openCommandAudit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Security("ADMIN_PASSWORD_RESET", "username", "alice")
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(logs, audit.FileName+".1")); !os.IsNotExist(err) {
		t.Fatalf("the command rotated the log: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(logs, audit.FileName))
	if err != nil || !bytes.HasPrefix(data, full) || !bytes.Contains(data, []byte("ADMIN_PASSWORD_RESET")) {
		t.Fatalf("log %q, %v", data, err)
	}
}
