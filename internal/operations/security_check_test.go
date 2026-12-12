package operations

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

type fakeSecurityFacts struct {
	c   SecurityCheck
	err error
}

func (f fakeSecurityFacts) SecurityCheck(context.Context) (SecurityCheck, error) { return f.c, f.err }

func securityCheck(t *testing.T, h *SecurityCheckHTTP, p *principal.Principal) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.Register(mux)
	r := httptest.NewRequest("GET", "/admin/api/security-check", nil)
	if p != nil {
		r = r.WithContext(principal.With(r.Context(), *p))
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestSecurityCheckIsForAdministratorsOnly(t *testing.T) {
	t.Parallel()
	facts := fakeSecurityFacts{c: SecurityCheck{Version: "3.5.6", Profile: "homelab", ProxyTrust: ProxyTrustAnyPeer,
		Administrators: 2, AdministratorsWithoutSecondFactor: 1}}
	h := &SecurityCheckHTTP{InstanceHTTP: &InstanceHTTP{Enabled: true}, Facts: facts, HTTPS: func(*http.Request) bool { return true }}
	user := principaltest.User(2)
	if w := securityCheck(t, h, &user); w.Code != http.StatusForbidden {
		t.Fatalf("user: %d", w.Code)
	}
	if w := securityCheck(t, h, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", w.Code)
	}
	admin := principaltest.Admin(1)
	w := securityCheck(t, h, &admin)
	var got map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("admin: %d %s", w.Code, w.Body)
	}
	want := map[string]any{"version": "3.5.6", "profile": "homelab", "browser_https": true, "secure_cookie": false,
		"host_restriction": false, "proxy_trust": "any_peer", "registration_open": false, "internal_ssh_blocked": false,
		"administrators": float64(2), "administrators_without_second_factor": float64(1)}
	if len(got) != len(want) {
		t.Fatalf("members %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}

	off := &SecurityCheckHTTP{InstanceHTTP: &InstanceHTTP{Enabled: false}, Facts: facts}
	if w := securityCheck(t, off, &admin); w.Code != http.StatusNotFound {
		t.Fatalf("admin panel off: %d", w.Code)
	}
}

func TestSecurityCheckHidesFailuresAndUnknownProfiles(t *testing.T) {
	t.Parallel()
	admin := principaltest.Admin(1)
	failing := &SecurityCheckHTTP{InstanceHTTP: &InstanceHTTP{Enabled: true}, Facts: fakeSecurityFacts{err: errors.New("disk /secret/path")}}
	if w := securityCheck(t, failing, &admin); w.Code < 500 || strings.Contains(w.Body.String(), "/secret/path") {
		t.Fatalf("failure: %d %s", w.Code, w.Body)
	}
	odd := &SecurityCheckHTTP{InstanceHTTP: &InstanceHTTP{Enabled: true}, Facts: fakeSecurityFacts{c: SecurityCheck{Profile: "custom"}}}
	if w := securityCheck(t, odd, &admin); !strings.Contains(w.Body.String(), `"profile":"unknown"`) {
		t.Fatalf("profile: %s", w.Body)
	}
}
