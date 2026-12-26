package audit

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
)

func TestViolationReport(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir, Options{BackupCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	allowed := 0
	h := &Violations{Logger: logger, Allow: func(int64) bool { allowed++; return allowed <= 1 }}
	mux := http.NewServeMux()
	h.Register(mux)
	post := func(body string, signedIn bool) int {
		r := httptest.NewRequest(http.MethodPost, "/api/account/policy-violations", strings.NewReader(body))
		if signedIn {
			r = r.WithContext(principal.With(r.Context(), principal.Principal{UserID: 7, SessionID: "s", Username: "ada", ClientIP: "192.0.2.1"}))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	good := `{"mode":"report","directive":"require-trusted-types-for","blocked":"trusted-types-sink","source":"https://ssh.example/static/js/x.js","line":12,"page":"/"}`
	for name, tc := range map[string]struct {
		body     string
		signedIn bool
		want     int
	}{
		"anonymous":         {good, false, http.StatusUnauthorized},
		"unknown member":    {`{"mode":"report","directive":"script-src","sample":"x"}`, true, http.StatusBadRequest},
		"unknown mode":      {`{"mode":"off","directive":"script-src"}`, true, http.StatusBadRequest},
		"forged directive":  {`{"mode":"enforce","directive":"x | user=root"}`, true, http.StatusBadRequest},
		"oversized address": {`{"mode":"enforce","directive":"script-src","blocked":"` + strings.Repeat("a", 201) + `"}`, true, http.StatusBadRequest},
		"not JSON":          {`mode=report`, true, http.StatusBadRequest},
	} {
		if got := post(tc.body, tc.signedIn); got != tc.want {
			t.Errorf("%s: status %d, want %d", name, got, tc.want)
		}
	}
	if allowed != 0 {
		t.Fatalf("refused reports used the limit %d times", allowed)
	}
	// The first report is written, the one over the limit is dropped; both
	// are answered alike.
	forged := `{"mode":"enforce","directive":"script-src-elem","blocked":"https://evil.example/x.js\n| user=root","source":"","line":0,"page":"/"}`
	for _, body := range []string{forged, good} {
		if got := post(body, true); got != http.StatusNoContent {
			t.Fatalf("status %d, want 204", got)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "security_audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d audit lines, want 1:\n%s", len(lines), data)
	}
	for _, want := range []string{"CSP_VIOLATION | ", "user=ada", "user_id=7", "ip=192.0.2.1", "mode=enforce",
		"directive=script-src-elem", `blocked=https://evil.example/x.js\\n\\\\| user=root`} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("audit line lacks %q:\n%s", want, lines[0])
		}
	}
}
