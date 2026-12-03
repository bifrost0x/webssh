package main

import (
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// After the way back to 3.3 changed the 3.3 data, 3.4 does not start the
// application (S3, legacy_changed) but stays reachable: /health 200,
// /ready 503 not_ready, so the image health check fails, and every other
// request 503 with the explanation and the commands. Nothing in DATA_DIR
// changes, so the next start still refuses. The process used to end there,
// and the container restarted in a loop.
func TestChangedLegacyDataServesTheExplanation(t *testing.T) {
	dir := migratedBesideLegacy(t)
	settings := filepath.Join(dir, "app_settings.json")
	raw, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, append(raw, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	before := legacyState(t, dir)

	r := startServe(t, serveOptions{dataDir: dir}, buildSystem(io.Discard))
	base := "http://" + r.addr
	if code, body := getJSON(t, base+"/health"); code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("/health: %d %v", code, body)
	}
	code, body := getJSON(t, base+"/ready")
	if code != http.StatusServiceUnavailable || body["status"] != "not_ready" {
		t.Fatalf("/ready: %d %v", code, body)
	}
	if failed, _ := body["failed"].([]any); len(failed) != 1 || failed[0] != "legacy_changed" {
		t.Fatalf("/ready failed: %v", body["failed"])
	}
	_, port, _ := net.SplitHostPort(r.addr)
	if got := probePorts(t.Context(), []string{port}, 2*time.Second, streams{stdout: io.Discard, stderr: io.Discard}); got != 1 {
		t.Fatalf("the health check passed: %d", got)
	}

	resp, page := blockedGet(t, base+"/", "text/html")
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("page: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{"docker compose run --rm webssh migrate --replace", "webssh migrate --replace", "3.3", "legacy_changed"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not name %q", want)
		}
	}
	checkVersionNeutral(t, page)
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("page headers: %v", resp.Header)
	}
	resp, api := blockedGet(t, base+"/api/hosts", "application/json")
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(api, `"code":"legacy_changed"`) || !strings.Contains(api, "migrate --replace") {
		t.Fatalf("API: %d %s", resp.StatusCode, api)
	}
	checkVersionNeutral(t, api)
	if err := r.stop(t); err != nil {
		t.Fatalf("serve: %v", err)
	}

	after := legacyState(t, dir)
	// The start narrows directory modes like the entrypoint; files and
	// their contents stay as they were.
	maps.DeleteFunc(after, func(_ string, f legacyFile) bool { return f.mode.IsDir() })
	maps.DeleteFunc(before, func(_ string, f legacyFile) bool { return f.mode.IsDir() })
	if !maps.Equal(before, after) {
		for rel, f := range after {
			if before[rel] != f {
				t.Errorf("%s changed", rel)
			}
		}
		for rel := range before {
			if _, ok := after[rel]; !ok {
				t.Errorf("%s removed", rel)
			}
		}
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := startMigration(t.Context(), cfg, os.LookupEnv, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("the next start no longer refuses")
	} else if _, ok := blockedStop(err); !ok {
		t.Fatalf("the next start: %v", err)
	}
}

// When the 3.3 data cannot be read for the comparison (here a folder
// without read permission), nothing is known about a change: the start
// reports legacy_unreadable with the owner as the remedy, never
// migrate --replace, and the log names the cause.
func TestUnreadableLegacyDataServesItsOwnExplanation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := migratedBesideLegacy(t)
	locked := filepath.Join(dir, "commands")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	r := startServe(t, serveOptions{dataDir: dir}, buildSystem(io.Discard))
	base := "http://" + r.addr
	code, body := getJSON(t, base+"/ready")
	if failed, _ := body["failed"].([]any); code != http.StatusServiceUnavailable || len(failed) != 1 || failed[0] != "legacy_unreadable" {
		t.Fatalf("/ready: %d %v", code, body)
	}
	resp, page := blockedGet(t, base+"/", "text/html")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("page: %d", resp.StatusCode)
	}
	for _, want := range []string{"cannot read the 3.3 data", "PUID", "legacy_unreadable"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not name %q", want)
		}
	}
	checkVersionNeutral(t, page)
	for _, unwanted := range []string{"migrate --replace", "changed after it was migrated", "commands"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("the page names %q", unwanted)
		}
	}
	resp, api := blockedGet(t, base+"/api/hosts", "application/json")
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(api, `"code":"legacy_unreadable"`) || strings.Contains(api, "migrate --replace") {
		t.Fatalf("API: %d %s", resp.StatusCode, api)
	}
	checkVersionNeutral(t, api)
	if err := r.stop(t); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if logs := r.logs.String(); !strings.Contains(logs, "permission denied") || !strings.Contains(logs, "commands") {
		t.Errorf("the log does not name the cause:\n%s", logs)
	}
}

func blockedGet(t *testing.T, url, accept string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", accept)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(raw)
}

// checkVersionNeutral fails when a blocked answer names a Go release: the
// page outlives the release it was written for. Only the title of the
// upgrade guide names one.
func checkVersionNeutral(t *testing.T, text string) {
	t.Helper()
	if strings.Contains(strings.ReplaceAll(text, `"Upgrading to 3.4"`, ""), "3.4") {
		t.Errorf("the answer names release 3.4: %s", text)
	}
}
