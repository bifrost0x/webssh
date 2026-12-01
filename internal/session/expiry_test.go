package session

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
)

// SessionExpiry tells a realtime connection the fixed end of its session
// and refuses a principal that names another user's or no session.
func TestSessionExpiry(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	s, tok := f.issue(t, 2, false)
	p, err := f.svc.Authenticate(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	end, err := f.svc.SessionExpiry(t.Context(), p)
	if err != nil || !end.Equal(s.ExpiresAt) {
		t.Fatalf("end %v %v, want %v", end, err, s.ExpiresAt)
	}
	other := p
	other.UserID = 1
	_, err = f.svc.SessionExpiry(t.Context(), other)
	wantAuthNeeded(t, err, "other user")
	_, err = f.svc.SessionExpiry(t.Context(), principal.Principal{UserID: 2, SessionID: "missing"})
	wantAuthNeeded(t, err, "unknown session")
}
