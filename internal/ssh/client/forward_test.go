package client

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
)

func TestDialListener(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(s), nil)
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("hello"))
		_ = conn.Close()
	}()
	addr := netip.MustParseAddrPort(l.Addr().String())
	conn, err := c.DialListener(t.Context(), addr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != "hello" {
		t.Errorf("read %q %v", got, err)
	}

	s.mu.Lock()
	s.refuse = ssh.Prohibited
	s.mu.Unlock()
	if _, err := c.DialListener(t.Context(), addr); fault.CodeOf(err) != fault.JumpForwardingRefused {
		t.Errorf("refused: %v", err)
	}

	// A connection counts until the server has closed it as well.
	open := func() int {
		c.execMu.Lock()
		defer c.execMu.Unlock()
		return c.forwards
	}
	for range 500 {
		if open() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if left := open(); left != 0 {
		t.Errorf("%d connections left behind", left)
	}

	// Openings the server leaves unanswered are bounded and end with their caller.
	c.execMu.Lock()
	c.forwards = maxForwards
	c.execMu.Unlock()
	if _, err := c.DialListener(t.Context(), addr); fault.CodeOf(err) != fault.Busy {
		t.Errorf("over the limit: %v", err)
	}
	c.execMu.Lock()
	c.forwards = 0
	c.execMu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	if conn, err := c.DialListener(ctx, addr); err == nil {
		_ = conn.Close()
		t.Error("an ended call got a connection")
	}
}

// deafConn is a channel whose server never answers a close: reads and
// writes go on waiting.
type deafConn struct {
	net.Conn
	gone   chan struct{}
	closed chan struct{}
}

func (d *deafConn) Read([]byte) (int, error)    { <-d.gone; return 0, io.EOF }
func (d *deafConn) Write(p []byte) (int, error) { return len(p), nil }
func (d *deafConn) Close() error                { close(d.closed); return nil }

func TestDetachedChannelClosesAtOnce(t *testing.T) {
	d := &deafConn{gone: make(chan struct{}), closed: make(chan struct{})}
	conn := detach(d)
	defer close(d.gone)
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	for name, done := range map[string]func() bool{
		"the read": func() bool {
			select {
			case err := <-read:
				return err != nil
			case <-time.After(5 * time.Second):
				return false
			}
		},
		"the request to close": func() bool {
			select {
			case <-d.closed:
				return true
			case <-time.After(5 * time.Second):
				return false
			}
		},
	} {
		if !done() {
			t.Errorf("%s did not end", name)
		}
	}
}

// A connection counts as long as its channel lives, also after its data
// has ended.
func TestForwardCountsUntilTheChannelEnds(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(s), nil)
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	open := func() int {
		c.execMu.Lock()
		defer c.execMu.Unlock()
		return c.forwards
	}
	var conns []net.Conn
	for range maxForwards {
		conn, err := c.DialListener(t.Context(), netip.MustParseAddrPort(l.Addr().String()))
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	if got := open(); got != maxForwards {
		t.Errorf("%d of %d open connections counted", got, maxForwards)
	}
	if _, err := c.DialListener(t.Context(), netip.MustParseAddrPort(l.Addr().String())); fault.CodeOf(err) != fault.Busy {
		t.Errorf("over the limit: %v", err)
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	for range 500 {
		if open() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%d connections left behind", open())
}
