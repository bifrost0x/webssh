package realtime

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// failingSessions fails Check with fail while it is set; the session
// itself stays valid.
type failingSessions struct {
	*fakeSessions
	fail atomic.Pointer[error]
}

func (f *failingSessions) Check(ctx context.Context, p principal.Principal) error {
	if err := f.fail.Load(); err != nil {
		return *err
	}
	return f.fakeSessions.Check(ctx, p)
}

// A session check that fails for another reason than authentication (a
// locked or unreachable database) closes the connection with a retryable
// code: the page reconnects and the upgrade authenticates again. Only an
// authentication failure ends the connection with 4003.
func TestSessionCheckErrorCloseCode(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		code   websocket.StatusCode
		reason string
	}{
		{"storage", fault.Wrap(fault.StorageError, errors.New("database is locked"), ""), protocol.CloseMaintenance, "session_check_failed"},
		{"unclassified", errors.New("i/o error"), protocol.CloseMaintenance, "session_check_failed"},
		{"authentication", fault.New(fault.AuthenticationNeeded, ""), protocol.CloseUnauthenticated, "session_ended"},
		{"rights", principal.ErrRightsReduced, protocol.CloseRightsChanged, string(principal.ReasonRoleChanged)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &testEnv{t: t, sessions: newFakeSessions(), limiter: &fakeLimiter{}, auditor: &fakeAuditor{}}
			failing := &failingSessions{fakeSessions: e.sessions}
			srv, err := NewServer(Config{RecheckInterval: 50 * time.Millisecond}, Deps{
				Origin: &OriginPolicy{}, Sessions: failing, Revocations: &e.sessions.feed, Log: discardLog(),
			})
			if err != nil {
				t.Fatal(err)
			}
			e.srv = srv
			mux := http.NewServeMux()
			mux.Handle("/ws", srv)
			e.ts = httptest.NewServer(mux)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = srv.Shutdown(ctx)
				e.ts.Close()
			})
			c := e.open(1, "s1")
			failing.fail.Store(&tc.err)
			if code, reason := c.closeStatus(); code != tc.code || reason != tc.reason {
				t.Fatalf("closed with %d %q, want %d %q", code, reason, tc.code, tc.reason)
			}
		})
	}
}
