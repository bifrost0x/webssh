package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// A state-changing request with a body is checked again once the body is
// there. The refusal keeps the cookie, which may be a newer session by
// now; signing out and requests without a body are not checked again.
func TestSessionIsCheckedAgainAfterTheBody(t *testing.T) {
	for _, c := range []struct {
		name, route, body string
		err               error
		want              int
	}{
		{"session stands", "/change-password", "a=b", nil, http.StatusNoContent},
		{"session ended", "/change-password", "a=b", fault.New(fault.AuthenticationNeeded, ""), http.StatusUnauthorized},
		{"role lost", "/change-password", "a=b", principal.ErrRightsReduced, http.StatusForbidden},
		{"storage failure", "/change-password", "a=b", errors.New("disk"), http.StatusServiceUnavailable},
		{"no body", "/change-password", "", fault.New(fault.AuthenticationNeeded, ""), http.StatusNoContent},
		{"sign-out", "/logout", "a=b", fault.New(fault.AuthenticationNeeded, ""), http.StatusNoContent},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEdge(t)
			e.h.Mux().HandleFunc("POST "+c.route, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			e.sessions.checkErr = c.err
			binding, token := e.csrf(alice.SessionID)
			w := e.do(req{method: http.MethodPost, target: c.route, token: "tok-alice", binding: binding, body: c.body,
				headers: map[string]string{"X-CSRFToken": token, "Accept": "application/json", "Origin": "http://webssh.test"}})
			if w.Code != c.want {
				t.Fatalf("status %d, want %d: %s", w.Code, c.want, w.Body)
			}
			for _, ck := range w.Header().Values("Set-Cookie") {
				if strings.HasPrefix(ck, "session=") {
					t.Errorf("the session cookie was changed: %s", ck)
				}
			}
		})
	}
}
