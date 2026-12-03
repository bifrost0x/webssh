package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// The start-up log names the transfer limits in effect once, so a
// support case can tell them from the log alone.
func TestTransferLimitsAreLogged(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	l := transfer.DefaultLimits
	l.MaxDownload, l.TempBytesPerUse = -1, 1<<30
	logTransferLimits(log, l, config.QuotaLimit{Global: 8, PerUser: 2})
	out := buf.String()
	for _, want := range []string{
		"level=INFO", `msg="transfer limits"`, "upload_bytes=5368709120", "download_bytes=-1",
		"folder_archive_bytes=1073741824", "copy_bytes=5368709120", "transfers_per_user=2", "transfers_global=8",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if strings.Count(out, "\n") != 1 {
		t.Errorf("want one line, got %q", out)
	}
}
