package realtime

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// expiringSessions tells the endpoint when each session ends; its Check
// does not look at the end, so only the endpoint's own expiry handling can
// close a connection before the periodic re-check.
type expiringSessions struct {
	*fakeSessions
	mu   sync.Mutex
	ends map[string]time.Time
}

func (x *expiringSessions) SessionExpiry(_ context.Context, p principal.Principal) (time.Time, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.ends[p.SessionID], nil
}

func newExpiringEnv(t *testing.T, mount func(*Server)) (*testEnv, *expiringSessions) {
	t.Helper()
	e := &testEnv{t: t, sessions: newFakeSessions(), limiter: &fakeLimiter{}, auditor: &fakeAuditor{}}
	x := &expiringSessions{fakeSessions: e.sessions, ends: map[string]time.Time{}}
	srv, err := NewServer(Config{RecheckInterval: time.Hour}, Deps{
		Origin: &OriginPolicy{}, Sessions: x, Revocations: &e.sessions.feed, Log: discardLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if mount != nil {
		mount(srv)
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
	return e, x
}

// An idle connection closes when its session ends, not at the next
// periodic re-check.
func TestIdleConnectionClosesAtSessionEnd(t *testing.T) {
	t.Parallel()
	e, x := newExpiringEnv(t, nil)
	x.ends["s1"] = time.Now().Add(300 * time.Millisecond)
	c := e.open(1, "s1")
	start := time.Now()
	if code, reason := c.closeStatus(); code != protocol.CloseUnauthenticated || reason != "session_ended" {
		t.Fatalf("close %d %q", code, reason)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("closed after %v", d)
	}
}

// Neither terminal input nor a read-only request is handled once the
// session has ended.
func TestNoFrameHandledAfterSessionEnd(t *testing.T) {
	t.Parallel()
	var late, handled atomic.Int32
	end := time.Now().Add(400 * time.Millisecond)
	// A frame read just before the end may be handled a moment later.
	const slack = 50 * time.Millisecond
	record := func() {
		handled.Add(1)
		if time.Now().After(end.Add(slack)) {
			late.Add(1)
		}
	}
	e, x := newExpiringEnv(t, func(s *Server) {
		s.Mount(protocol.Handle("test.read", protocol.Spec{MaxPayload: 64}, func(context.Context, protocol.Peer, protocol.Empty) (*protocol.Empty, error) {
			record()
			return nil, nil
		}))
		s.HandleBinary(func(protocol.Peer, []byte) error {
			record()
			return nil
		})
	})
	x.ends["s1"] = end
	c := e.open(1, "s1")
	input := protocol.AppendFrame(nil, protocol.Frame{Kind: protocol.KindInput, Channel: 1, Seq: 1, Data: []byte("x")})
	go func() {
		for {
			if c.ws.Write(c.ctx, websocket.MessageBinary, input) != nil {
				return
			}
			if c.ws.Write(c.ctx, websocket.MessageText, []byte(`{"v":1,"t":"test.read"}`)) != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if code, _ := c.closeStatus(); code != protocol.CloseUnauthenticated {
		t.Fatalf("close %d", code)
	}
	waitFor(t, func() bool { return e.srv.Stats().Conns == 0 })
	if handled.Load() == 0 {
		t.Fatal("no frame handled before the end")
	}
	if late.Load() != 0 {
		t.Fatalf("%d frames handled after the session ended", late.Load())
	}
}

// A past end is expired; an unknown end (a validator without
// SessionExpiry) leaves expiry to the periodic re-check.
func TestConnExpired(t *testing.T) {
	t.Parallel()
	c := &Conn{}
	c.expires.Store(time.Now().Add(-time.Second).UnixNano())
	if !c.expired() {
		t.Fatal("a past end is not expired")
	}
	c.expires.Store(0)
	if c.expired() {
		t.Fatal("an unknown end counts as expired")
	}
}

// A session extended before its end keeps its connections: at the old
// end the connection reads the new one and closes only then.
func TestExtendedSessionKeepsItsConnection(t *testing.T) {
	t.Parallel()
	e, x := newExpiringEnv(t, nil)
	first := time.Now().Add(300 * time.Millisecond)
	x.ends["s1"] = first
	c := e.open(1, "s1")
	x.mu.Lock()
	x.ends["s1"] = time.Now().Add(1500 * time.Millisecond)
	x.mu.Unlock()
	if code, reason := c.closeStatus(); code != protocol.CloseUnauthenticated || reason != "session_ended" {
		t.Fatalf("close %d %q", code, reason)
	}
	if time.Now().Before(first.Add(time.Second)) {
		t.Fatal("the connection closed at the old end")
	}
}
