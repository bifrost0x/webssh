package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/store"
)

// "Stay signed in" moves the end to one account lifetime from now, never
// past ExtendLimit after the sign-in, and only for a valid session.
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

	// The cap: however often it is extended, a normal sign-in ends no later
	// than ExtendLimit after it started.
	g := newFixture(t, minutes(480))
	long, longTok := g.issue(t, 2, false)
	lp, _ := g.svc.Authenticate(t.Context(), longTok)
	limit := long.AuthenticatedAt.Add(ExtendLimit)
	g.clock.add(8*time.Hour - 4*time.Minute) // inside the window before the end
	if end, moved, err := g.svc.Extend(t.Context(), lp); err != nil || !moved || !end.Equal(limit) {
		t.Fatalf("extend before the cap: %v %v %v, cap %v", end, moved, err, limit)
	}
	g.clock.add(4*time.Hour - time.Minute) // five minutes before the cap
	if end, moved, err := g.svc.Extend(t.Context(), lp); err != nil || moved || !end.Equal(limit) {
		t.Fatalf("a session at the cap was extended: %v %v %v", end, moved, err)
	}

	// Short sign-ins can be extended step by step until shortly before the
	// cap, never past it.
	h := newFixture(t, minutes(30))
	short, shortTok := h.issue(t, 2, false)
	sp, _ := h.svc.Authenticate(t.Context(), shortTok)
	limit = short.AuthenticatedAt.Add(ExtendLimit)
	extensions := 0
	end = short.ExpiresAt
	for {
		h.clock.add(end.Sub(h.clock.now()) - 4*time.Minute) // inside the window before each end
		next, moved, err := h.svc.Extend(t.Context(), sp)
		if err != nil {
			t.Fatalf("extend after %v: %v", h.clock.now().Sub(short.AuthenticatedAt), err)
		}
		if next.After(limit) {
			t.Fatalf("end %v beyond the cap %v", next, limit)
		}
		if !moved {
			if !next.Equal(limit) {
				t.Fatalf("refused before the cap: end %v, cap %v", next, limit)
			}
			break
		}
		end = next
		extensions++
	}
	if extensions < 20 {
		t.Fatalf("only %d extensions before the cap", extensions)
	}

	// A remembered sign-in keeps its own lifetime: the cap neither shortens
	// nor extends it.
	r := newFixture(t, minutes(30))
	rem, remTok := r.issue(t, 2, true)
	rp, _ := r.svc.Authenticate(t.Context(), remTok)
	r.clock.add(RememberLifetime - 2*time.Minute)
	if end, moved, err := r.svc.Extend(t.Context(), rp); err != nil || moved || !end.Equal(rem.ExpiresAt) {
		t.Fatalf("remembered sign-in: %v %v %v, want %v", end, moved, err, rem.ExpiresAt)
	}

	// Outside the last minutes before the end nothing moves: a script that
	// calls the endpoint in a loop does not keep a sign-in open.
	f.clock.add(10 * time.Minute)
	before, _ := f.svc.SessionExpiry(t.Context(), p)
	if got, moved, err := f.svc.Extend(t.Context(), p); err != nil || moved || !got.Equal(before) {
		t.Fatalf("extend outside the window: %v %v %v", got, moved, err)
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
	// Right after an extension the session is far from its end: the
	// request is answered without moving it and without an audit entry.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, withPrincipal(httptest.NewRequest("POST", "/api/account/session/extend", nil), p))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"extended":false`) {
		t.Fatalf("repeat: %d %s", rec.Code, rec.Body)
	}
	if len(audit) != 1 {
		t.Fatalf("a refused extension was audited: %v", audit)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/account/session/extend", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d %s", rec.Code, rec.Body)
	}
}

// Up to shortly before ExtendLimit the endpoint extends; at the cap it
// answers extended:false with the unchanged end and writes no audit entry.
func TestExtendHTTPAtLimit(t *testing.T) {
	t.Parallel()
	f := newFixture(t, minutes(480))
	s, tok := f.issue(t, 2, false)
	p, _ := f.svc.Authenticate(t.Context(), tok)
	var audit []string
	h := &HTTP{Service: f.svc, Audit: auditFunc(func(e string, kv ...any) { audit = append(audit, e) })}
	mux := http.NewServeMux()
	h.Register(mux)
	limit := s.AuthenticatedAt.Add(ExtendLimit)
	extend := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, withPrincipal(httptest.NewRequest("POST", "/api/account/session/extend", nil), p))
		var body map[string]any
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return body
	}
	f.clock.add(8*time.Hour - 4*time.Minute)
	if body := extend(); body["extended"] != true || body["expires_at_ms"] != float64(limit.UnixMilli()) {
		t.Fatalf("before the cap: %v (cap %v)", body, limit.UnixMilli())
	}
	f.clock.add(4*time.Hour - time.Minute) // five minutes before the cap
	if body := extend(); body["extended"] != false || body["expires_at_ms"] != float64(limit.UnixMilli()) {
		t.Fatalf("at the cap: %v", body)
	}
	if len(audit) != 1 {
		t.Fatalf("audit %v", audit)
	}
}

// A rotation that keeps the browser signed in (password change,
// RenewAfter) keeps the sign-in time: ExtendLimit counts from the sign-in,
// and the session list reports it as started_at.
func TestExtendLimitSurvivesRotation(t *testing.T) {
	f := newFixture(t, minutes(30))
	first, tok := f.issue(t, 2, false)
	signIn := first.AuthenticatedAt
	p, err := f.svc.Authenticate(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	end := first.ExpiresAt
	for {
		f.clock.add(end.Sub(f.clock.now()) - 4*time.Minute)
		next, moved, err := f.svc.Extend(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		if !moved {
			break
		}
		end = next
	}
	if !end.Equal(signIn.Add(ExtendLimit)) {
		t.Fatalf("cap not reached: %v", end)
	}
	cur, err := f.svc.Lookup(t.Context(), p.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	var fresh Session
	var freshTok string
	err = f.svc.db.Write(t.Context(), func(tx *store.Tx) error {
		if _, err := f.svc.RevokeUserTx(t.Context(), tx, 2, "password_changed", ""); err != nil {
			return err
		}
		fresh, freshTok, err = f.svc.IssueTx(t.Context(), tx, IssueRequest{UserID: 2, Generation: cur.AuthGeneration,
			PrimaryMethod: cur.PrimaryMethod, Methods: cur.Methods, Assurance: cur.Assurance, Remember: cur.Remember,
			StrongAt: cur.StrongAt, ExpiresAt: cur.ExpiresAt, AuthenticatedAt: cur.AuthenticatedAt})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if !fresh.AuthenticatedAt.Equal(signIn) {
		t.Fatalf("rotated session started at %v, signed in at %v", fresh.AuthenticatedAt, signIn)
	}
	fp, err := f.svc.Authenticate(t.Context(), freshTok)
	if err != nil {
		t.Fatal(err)
	}
	if next, moved, err := f.svc.Extend(t.Context(), fp); err != nil || moved && next.After(signIn.Add(ExtendLimit)) {
		t.Fatalf("session of the sign-in at %v extended to %v (%v)", signIn, next, err)
	}
}
