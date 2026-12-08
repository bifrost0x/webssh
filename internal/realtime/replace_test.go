package realtime

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

func (e *testEnv) dialReplacing(tok, id string) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(e.t.Context(), 20*time.Second)
	e.t.Cleanup(cancel)
	return websocket.Dial(ctx, e.wsURL()+"?replaces="+id, &websocket.DialOptions{
		HTTPHeader:   http.Header{"Origin": {e.ts.URL}, "Cookie": {DefaultCookieName + "=" + tok}},
		Subprotocols: []string{protocol.Subprotocol(protocol.Version)},
	})
}

// A page at the connection limit gets the slot of the connection it
// replaces.
func TestReplacedConnectionFreesItsSlot(t *testing.T) {
	e := newEnv(t, Config{MaxConnsPerUser: 1}, nil)
	for range 20 {
		c := e.open(1, "s1")
		ws, _, err := e.dialReplacing("tok-s1", c.hello.ConnectionID)
		if err != nil {
			t.Fatal(err)
		}
		if _, b, err := ws.Read(t.Context()); err != nil {
			t.Fatalf("no hello: %s %v", b, err)
		}
		_ = ws.Close(websocket.StatusNormalClosure, "")
		for e.srv.Stats().Conns > 0 {
			time.Sleep(time.Millisecond)
		}
	}
}

// While the old connection still handles a frame, the page is not told
// that it is connected again.
func TestReconnectWaitsForTheFrameBeingHandled(t *testing.T) {
	entered, leave := make(chan struct{}), make(chan struct{})
	e := newEnv(t, Config{}, func(s *Server) {
		s.HandleBinary(func(protocol.Peer, []byte) error {
			close(entered)
			<-leave
			return nil
		})
	})
	c := e.open(1, "s1")
	if err := c.ws.Write(c.ctx, websocket.MessageBinary, []byte{1}); err != nil {
		t.Fatal(err)
	}
	<-entered
	connected := make(chan error, 1)
	go func() {
		ws, _, err := e.dialReplacing("tok-s1", c.hello.ConnectionID)
		if err == nil {
			_ = ws.CloseNow()
		}
		connected <- err
	}()
	select {
	case err := <-connected:
		close(leave)
		t.Fatalf("connected while a frame was being handled (err %v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(leave)
	if err := <-connected; err != nil {
		t.Fatal(err)
	}
}
