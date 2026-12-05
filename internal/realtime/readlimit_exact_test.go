package realtime

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// A binary frame of exactly ReadLimit bytes, which the default limit is
// sized for (a full input frame plus the header), is within ReadLimit and
// needs no large-message budget: with that budget in use it still passes.
func TestFrameOfExactlyReadLimitNeedsNoBudget(t *testing.T) {
	mount := func(s *Server) {
		s.Mount(protocol.Handle("test.big", protocol.Spec{MaxPayload: 1 << 20},
			func(context.Context, protocol.Peer, protocol.Empty) (*protocol.Empty, error) { return nil, nil }))
		s.HandleBinary(func(protocol.Peer, []byte) error { return nil })
	}
	const limit = 1024
	e := newEnv(t, Config{ReadLimit: limit, ReadBudget: 1}, mount)
	e.srv.readWait = 100 * time.Millisecond

	ok := e.open(1, "a")
	if err := ok.ws.Write(ok.ctx, websocket.MessageBinary, make([]byte, limit-1)); err != nil {
		t.Fatal(err)
	}
	if r := ok.request(`{"v":1,"t":"session.keepalive","id":"k"}`); !r.OK {
		t.Fatalf("after a frame of ReadLimit-1 bytes: %+v", r)
	}

	c := e.open(1, "b")
	if err := c.ws.Write(c.ctx, websocket.MessageBinary, make([]byte, limit)); err != nil {
		t.Fatal(err)
	}
	c.write(`{"v":1,"t":"session.keepalive","id":"k"}`)
	typ, _, err := c.ws.Read(c.ctx)
	if err != nil {
		t.Errorf("a frame of exactly ReadLimit bytes closed the connection: %v", err)
	} else if typ != websocket.MessageText {
		t.Errorf("unexpected frame type %v", typ)
	}
}
