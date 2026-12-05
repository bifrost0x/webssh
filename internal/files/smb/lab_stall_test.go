package smb

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// A server that keeps the connection open but stops answering a CREATE
// must not hang the operation: the library waits for the final answer of
// a CREATE after its deadline, so the backend ends the source once the
// answer is overdue, as for a stalled READ or WRITE.
func TestLabStallOnCreate(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			p := newProxy(t, tg.port)
			cfg := labConfig(t, p.port(), p.dial)
			// The grace of at least a minute (MinStallGrace) is shortened
			// here; TestStallGraceCoversAnOplockBreak pins the default.
			cfg.IOIdleTimeout, cfg.StallGrace = 2*time.Second, 2*time.Second
			b := connectLab(t, tg, &cfg)
			dir := labDir(t, b)

			p.up.Store(true)
			p.down.Store(true)
			done := make(chan error, 1)
			go func() {
				_, err := b.Stat(t.Context(), dir, false)
				done <- err
			}()
			select {
			case err := <-done:
				if !isCode(err, fault.FileTimeout) && !isCode(err, fault.SourceUnavailable) {
					t.Errorf("stalled stat: %v", err)
				}
			case <-time.After(4 * cfg.IOIdleTimeout):
				b.taint()
				p.close()
				t.Fatal("stat still blocked after the server stopped answering")
			}
			if err := b.alive(); err == nil {
				t.Error("the source survived a CREATE without an answer")
			}
			p.close()
		})
	}
}

// stallAfter forwards the first n writes of the client and then pauses
// the proxy in both directions, so the server never answers again.
type stallAfter struct {
	net.Conn
	p      *proxy
	n      int32
	writes atomic.Int32
}

func (c *stallAfter) Write(b []byte) (int, error) {
	if c.writes.Add(1) > c.n {
		c.p.up.Store(true)
		c.p.down.Store(true)
	}
	return c.Conn.Write(b)
}

// Connect bounds TREE_CONNECT and the access probe as well: a server that
// stops answering after the session setup ends the attempt instead of
// keeping it (and its quota slot) forever.
func TestLabStallDuringConnect(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			p := newProxy(t, tg.port)
			// NEGOTIATE and the two SESSION_SETUP requests pass, each
			// written as its length and its message.
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := p.dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &stallAfter{Conn: c, p: p, n: 6}, nil
			}
			cfg := labConfig(t, p.port(), dial)
			cfg.ConnectTimeout, cfg.IOIdleTimeout = 2*time.Second, 2*time.Second
			done := make(chan error, 1)
			go func() {
				b, err := Connect(t.Context(), cfg, tg.target())
				if err == nil {
					_ = b.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("connect succeeded through a stalled server")
				}
			case <-time.After(4 * (cfg.ConnectTimeout + cfg.IOIdleTimeout)):
				p.close()
				t.Fatal("connect still blocked after the server stopped answering")
			}
			p.close()
		})
	}
}
