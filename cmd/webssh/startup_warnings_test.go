package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/config"
)

func TestLogStartupWarningsOncePerVariable(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	logStartupWarnings(log, []config.Warning{
		{Kind: config.WarnPython, Variable: "CORS_ORIGINS", Message: "wildcard enabled"},
		{Kind: config.WarnSecurity, Variable: "CORS_ORIGINS", Message: "homelab wildcard"},
		{Kind: config.WarnOrigin, Variable: "CORS_ORIGINS", Message: "same origin only"},
		{Kind: config.WarnSecurity, Variable: bootstrapRegistrationVariable, Message: "bootstrap"},
		{Kind: config.WarnInfo, Message: "first"},
		{Kind: config.WarnInfo, Message: "second"},
	})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines:\n%s", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "kind=config") || !strings.Contains(lines[0], `message="wildcard enabled; homelab wildcard; same origin only"`) {
		t.Fatalf("CORS line: %s", lines[0])
	}
	if strings.Contains(buf.String(), "python") || strings.Contains(buf.String(), "bootstrap") {
		t.Fatalf("unexpected output:\n%s", buf.String())
	}
}
