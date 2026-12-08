package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/backup"
)

// untilExtracted is a context that ends once a file matches pattern.
type untilExtracted struct {
	context.Context
	pattern string
}

func (c untilExtracted) Err() error {
	if found, _ := filepath.Glob(c.pattern); len(found) > 0 {
		return context.Canceled
	}
	return nil
}

// A check of a 3.3 archive that is cancelled after SECRET_KEY was
// extracted stops and removes the extraction.
func TestCancelledVerifyRemovesTheExtraction(t *testing.T) {
	adminEnv(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	in, done, err := verifyInstallation(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	ctx := untilExtracted{t.Context(), filepath.Join(in.Work, "inspect-*", "secret_key")}
	if _, err := backup.Inspect(ctx, in, filepath.Join(goldenBackups, "online-recovery-snapshot.zip")); err == nil {
		t.Error("a cancelled check succeeded")
	}
	entries, err := os.ReadDir(in.Work)
	if err != nil || len(entries) != 0 {
		t.Errorf("left behind: %v %v", entries, err)
	}
}

// Ctrl-C ends the context of `backup create` and `backup verify`, so the
// command can clean up instead of ending at once.
func TestInterruptEndsTheCommandContext(t *testing.T) {
	code := interruptible(t.Context(), func(ctx context.Context) int {
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		if err := self.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("the context did not end")
		}
		if err := interrupted(ctx, errors.New("archive is unreadable")); !strings.HasPrefix(err.Error(), "interrupted: ") {
			t.Errorf("message %q", err)
		}
		return 1
	})
	if code != 1 {
		t.Errorf("exit code %d", code)
	}
}
