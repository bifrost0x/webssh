package main

import (
	"bytes"
	"log/slog"
	"path/filepath"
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

// The values the homelab profile sets on purpose share one INFO line; a
// variable with one message that is not routine stays a warning.
func TestLogStartupWarningsFoldsHomelabDefaults(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	logStartupWarnings(log, []config.Warning{
		{Kind: config.WarnSecret, Message: "Loaded persisted SECRET_KEY", Routine: config.RoutineInfo},
		{Kind: config.WarnPython, Variable: "CORS_ORIGINS", Message: "wildcard", Routine: config.RoutineHomelab},
		{Kind: config.WarnSecurity, Variable: "SESSION_COOKIE_SECURE", Message: "cookie", Routine: config.RoutineHomelab},
		{Kind: config.WarnSecurity, Variable: "BLOCK_INTERNAL_SSH", Message: "internal", Routine: config.RoutineHomelab},
		{Kind: config.WarnSecurity, Variable: "BLOCK_INTERNAL_SSH", Message: "real problem"},
		{Kind: config.WarnSecurity, Variable: "REGISTRATION_ENABLED", Message: "open"},
	})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines:\n%s", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "Loaded persisted SECRET_KEY") {
		t.Fatalf("secret line: %s", lines[0])
	}
	if !strings.Contains(lines[1], "level=WARN") || !strings.Contains(lines[1], "variable=BLOCK_INTERNAL_SSH") {
		t.Fatalf("mixed line: %s", lines[1])
	}
	if !strings.Contains(lines[2], "level=WARN") || !strings.Contains(lines[2], "variable=REGISTRATION_ENABLED") {
		t.Fatalf("registration line: %s", lines[2])
	}
	if !strings.Contains(lines[3], `level=INFO msg="homelab profile" settings="CORS_ORIGINS, SESSION_COOKIE_SECURE"`) {
		t.Fatalf("homelab line: %s", lines[3])
	}
}

// A first start with the settings of the shipped docker-compose.yml
// warns only about the unclaimed instance and names the data state in
// words.
func TestHomelabComposeFirstStartLog(t *testing.T) {
	env := map[string]string{
		"DATA_DIR": filepath.Join(t.TempDir(), "data"), "TMPDIR": t.TempDir(), "BACKUP_TEMP_DIR": t.TempDir(),
		"DEPLOYMENT_PROFILE": "homelab", "CORS_ORIGINS": "*", "ALLOW_CORS_WILDCARD": "true", "TRUSTED_PROXIES": "0",
		"SESSION_COOKIE_SECURE": "false", "TMUX_SESSION_PREFIX": "webssh", "TOTP_ENABLED": "true",
		"STEP_UP_MAX_AGE_SECONDS": "300", "BACKUP_RECOVERY_DURABLE": "true",
	}
	var logs bytes.Buffer
	sys, err := openSystem(t.Context(), bootInput{lookup: lookupMap(env), log: slog.New(slog.NewTextHandler(&logs, nil)),
		stopping: func() bool { return false }, fastHashing: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sys.close()
	var warnings []string
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") {
			warnings = append(warnings, line)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "No administrator account exists") {
		t.Fatalf("warnings on a first start:\n%s", strings.Join(warnings, "\n"))
	}
	for _, want := range []string{`msg="homelab profile"`, `not_set=ALLOWED_HOSTS`, `meaning="new data directory"`, "Generated a new SECRET_KEY"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("missing %q:\n%s", want, logs.String())
		}
	}
}

// An unset protection shares the homelab line but is named apart from
// the values the profile sets on purpose.
func TestLogStartupWarningsNamesUnsetProtection(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	logStartupWarnings(log, []config.Warning{
		{Kind: config.WarnSecurity, Variable: "SESSION_COOKIE_SECURE", Message: "cookie", Routine: config.RoutineHomelab},
		{Kind: config.WarnOrigin, Variable: "ALLOWED_HOSTS", Message: "rebinding", Routine: config.RoutineHomelabUnset},
	})
	out := strings.TrimSpace(buf.String())
	if strings.Count(out, "\n") != 0 || !strings.Contains(out, "level=INFO") {
		t.Fatalf("want one INFO line:\n%s", out)
	}
	for _, want := range []string{`settings=SESSION_COOKIE_SECURE`, `not_set=ALLOWED_HOSTS`, "not by choice", "ALLOWED_HOSTS: rebinding"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q: %s", want, out)
		}
	}
	buf.Reset()
	logStartupWarnings(log, []config.Warning{{Kind: config.WarnOrigin, Variable: "ALLOWED_HOSTS", Message: "rebinding", Routine: config.RoutineHomelabUnset}})
	if !strings.Contains(buf.String(), `msg="homelab profile" settings="" not_set=ALLOWED_HOSTS`) {
		t.Fatalf("unset only: %s", buf.String())
	}
}
