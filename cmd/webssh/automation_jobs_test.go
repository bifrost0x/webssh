package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A damaged jobs database is reported, not repaired; the caller starts
// without it (steps run in the SSH session).
func TestOpenAutomationJobs(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.db")
	db, err := openAutomationJobs(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = openAutomationJobs(good); err != nil {
		t.Fatalf("second open: %v", err)
	}
	_ = db.Close()
	bad := filepath.Join(dir, "bad.db")
	if err := os.WriteFile(bad, []byte("not a database, not at all, definitely not SQLite format 3"), 0o600); err != nil {
		t.Fatal(err)
	}
	if db, err := openAutomationJobs(bad); err == nil {
		_ = db.Close()
		t.Fatal("a damaged jobs database opened")
	}
}
