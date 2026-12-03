package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// "Stay signed in" moves the end to one account lifetime from now, never
// past RememberLifetime after the sign-in, and only for a valid session.
func TestExtend(t *testing.T) {
	t.Parallel()
	f := newFixture(t, minutes(30))
	_, tok := f.issue(t, 2, false)
	p, err := f.svc.Authenticate(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	f.clock.add(26 * time.Minute)
	end, moved, err := f.svc.Extend(t.Context(), p)
	if err != nil || !moved || !end.Equal(f.clock.now().Add(30*time.Minute)) {
		t.Fatalf("extend: %v %v %v", end, moved, err)
	}
	f.clock.add(10 * time.Minute) // past the original end
	if _, err := f.svc.Authenticate(t.Context(), tok); err != nil {
		t.Fatalf("the extended session ended at its old end: %v", err)
	}
	if got, err := f.svc.SessionExpiry(t.Context(), p); err != nil || !got.Equal(end) {
		t.Fatalf("expiry %v %v", got, err)
	}

	// The cap: no session lives longer than a remembered sign-in, however
	// often it is extended.
	g := newFixture(t, minutes(480))
	long, longTok := g.issue(t, 2, false)
	lp, _ := g.svc.Authenticate(t.Context(), longTok)
	limit := long.AuthenticatedAt.Add(RememberLifetime)
	for g.clock.now().Add(7 * time.Hour).Before(limit) {
		g.clock.add(7 * time.Hour)
		if end, _, err = g.svc.Extend(t.Context(), lp); err != nil {
			t.Fatalf("extend after %v: %v", g.clock.now().Sub(long.AuthenticatedAt), err)
		}
		if end.After(limit) {
			t.Fatalf("end %v beyond the cap %v", end, limit)
		}
	}
	if !end.Equal(limit) {
		t.Fatalf("end %v, cap %v", end, limit)
	}
	if _, moved, err := g.svc.Extend(t.Context(), lp); err != nil || moved {
		t.Fatalf("a session at the cap was extended: %v %v", moved, err)
	}

	// An ended session is not brought back.
	f.clock.add(time.Hour)
	_, _, err = f.svc.Extend(t.Context(), p)
	wantAuthNeeded(t, err, "expired session")

	// A principal for another account's session does not extend it.
	_, tok2 := f.issue(t, 1, false)
	other, _ := f.svc.Authenticate(t.Context(), tok2)
	other.UserID = 2
	_, _, err = f.svc.Extend(t.Context(), other)
	wantAuthNeeded(t, err, "foreign session")
}

func TestExtendHTTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	_, tok := f.issue(t, 2, false)
	p, _ := f.svc.Authenticate(t.Context(), tok)
	var audit []string
	h := &HTTP{Service: f.svc, Audit: auditFunc(func(e string, kv ...any) { audit = append(audit, e) })}
	mux := http.NewServeMux()
	h.Register(mux)
	f.clock.add(27 * time.Minute)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, withPrincipal(httptest.NewRequest("POST", "/api/account/session/extend", nil), p))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"extended":true`) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(audit) != 1 || audit[0] != "SESSION_EXTENDED" {
		t.Fatalf("audit %v", audit)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/account/session/extend", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d %s", rec.Code, rec.Body)
	}
}
