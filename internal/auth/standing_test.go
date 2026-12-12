package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/session"
	"github.com/bifrost0x/webssh/internal/store"
)

// standing answers Flow.Standing with err and records the accounts asked.
type standing struct {
	mu    sync.Mutex
	err   error
	asked []int64
}

func (s *standing) check(_ context.Context, userID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, userID)
	return s.err
}

func (s *standing) set(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

// TestPasskeySignInAsksStanding: a passkey proves no directory password,
// so a directory that refuses the account stops the sign-in before a
// session exists, and a directory without a verdict answers as the
// directory sign-in does.
func TestPasskeySignInAsksStanding(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	st := &standing{}
	e.flow.Standing = st.check
	a := e.createUser(t, "alice", "fixture-pw1")
	b := e.browser()
	sign := func() (*httptest.ResponseRecorder, error) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/webauthn/auth/verify", nil)
		r.AddCookie(&http.Cookie{Name: "session_binding", Value: b.cookies["session_binding"]})
		return w, e.flow.SignInDirect(w, r, a.ID, "passkey", AssurancePhishingResistant, nil)
	}
	if _, err := sign(); err != nil || len(st.asked) != 1 || st.asked[0] != a.ID {
		t.Fatalf("eligible: %v, asked %v", err, st.asked)
	}
	for _, refusal := range []error{fault.New(fault.AuthenticationNeeded, ""), fault.New(fault.Unavailable, "Directory sign-in is temporarily unavailable")} {
		st.set(refusal)
		e.audit.events = nil
		w, err := sign()
		if fault.CodeOf(err) != fault.CodeOf(refusal) {
			t.Fatalf("refused: %v", err)
		}
		if len(w.Result().Cookies()) != 0 || e.audit.has("AUTHENTICATION_SUCCESS") {
			t.Fatal("a refused account got a session")
		}
	}
}

// TestSecondFactorAndRenewalAskStanding: a pending sign-in completed with
// a second factor and a renewed session are confirmed too.
func TestSecondFactorAndRenewalAskStanding(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	st := &standing{}
	e.flow.Standing = st.check
	a := e.createUser(t, "alice", "fixture-pw1")
	_ = e.flow.DB.Write(t.Context(), func(tx *store.Tx) error { return e.flow.Accounts.SetMFARequiredTx(t.Context(), tx, a.ID, true) })
	e.totp.enrolled[a.ID] = true
	b := e.browser()
	b.do("POST", "/login", creds("alice", "fixture-pw1"))
	st.set(fault.New(fault.AuthenticationNeeded, ""))
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login/mfa", nil)
	r.AddCookie(&http.Cookie{Name: "session_binding", Value: b.cookies["session_binding"]})
	if _, err := e.flow.CompletePending(w, r, a.ID, "totp", session.MFA); fault.CodeOf(err) != fault.AuthenticationNeeded {
		t.Fatalf("second factor: %v", err)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("a refused account got a session")
	}

	st.set(nil)
	b = e.browser()
	b.do("POST", "/login", creds("alice", "fixture-pw1"))
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/login/mfa", nil)
	r.AddCookie(&http.Cookie{Name: "session_binding", Value: b.cookies["session_binding"]})
	if _, err := e.flow.CompletePending(w, r, a.ID, "totp", session.MFA); err != nil {
		t.Fatal(err)
	}
	for _, c := range w.Result().Cookies() {
		b.cookies[c.Name] = c.Value
	}
	p := b.principal(t)
	st.set(fault.New(fault.AuthenticationNeeded, ""))
	changed := false
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/api/account/oidc/unlink", nil).WithContext(principal.With(t.Context(), p))
	err := e.flow.RenewAfter(w, r, principal.ReasonLogout, func(context.Context, *store.Tx) error { changed = true; return nil })
	if fault.CodeOf(err) != fault.AuthenticationNeeded || changed || len(w.Result().Cookies()) != 0 {
		t.Fatalf("renewal of a refused account: %v, changed %v", err, changed)
	}
}
