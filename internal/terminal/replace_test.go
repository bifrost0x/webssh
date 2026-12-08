package terminal_test

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/terminal"
)

// holdingProxy forwards TCP connections to the server. While held, it
// keeps what browsers send, as a network path that is interrupted does,
// and delivers it on release. Connections opened after hold pass.
type holdingProxy struct {
	url    string
	target string

	mu    sync.Mutex
	links []*link
}

type link struct {
	mu      sync.Mutex
	held    bool
	pending bytes.Buffer
	up      net.Conn
}

func (l *link) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held {
		return l.pending.Write(b)
	}
	return l.up.Write(b)
}

func newHoldingProxy(t *testing.T, target string) *holdingProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &holdingProxy{url: "http://" + ln.Addr().String(), target: strings.TrimPrefix(target, "http://")}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		for _, l := range p.links {
			_ = l.up.Close()
		}
		p.mu.Unlock()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", p.target)
			if err != nil {
				_ = down.Close()
				continue
			}
			l := &link{up: up}
			p.mu.Lock()
			p.links = append(p.links, l)
			p.mu.Unlock()
			wg.Go(func() { _, _ = io.Copy(l, down) })
			wg.Go(func() { _, _ = io.Copy(down, up); _ = down.Close() })
		}
	})
	return p
}

func (p *holdingProxy) each(f func(*link)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.links {
		l.mu.Lock()
		f(l)
		l.mu.Unlock()
	}
}

func (p *holdingProxy) hold() { p.each(func(l *link) { l.held = true }) }

func (p *holdingProxy) waitHeld(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		n := 0
		p.each(func(l *link) { n += l.pending.Len() })
		if n > 0 {
			return
		}
	}
	t.Fatal("the proxy holds no input")
}

func (p *holdingProxy) release() {
	p.each(func(l *link) {
		_, _ = l.pending.WriteTo(l.up)
		l.held = false
	})
}

// trickle delivers what the first connection sent in small pieces.
func (p *holdingProxy) trickle() {
	p.mu.Lock()
	l := p.links[0]
	p.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	for b := l.pending.Next(50); len(b) > 0; b = l.pending.Next(50) {
		if _, err := l.up.Write(b); err != nil {
			return
		}
		time.Sleep(500 * time.Microsecond)
	}
}

// replay attaches to the session and returns its whole output.
func (c *conn) replay(id string) string {
	c.t.Helper()
	got, res := c.until(c.send(protocol.TypeTerminalAttach, protocol.TerminalAttach{Ch: 1, SessionID: id}))
	if !res.OK {
		c.t.Fatalf("attach: %+v", res.Err)
	}
	var b bytes.Buffer
	for _, m := range got {
		if f, err := protocol.DecodeFrame(m.frame, 1<<20); m.frame != nil && err == nil {
			b.Write(f.Data)
		}
	}
	return b.String()
}

// Input the network held back must not reach the shell once the page has
// its new connection, also when the new connection belongs to a later
// sign-in of the same account.
func TestHeldInputDoesNotRunAfterReconnect(t *testing.T) {
	for _, login := range []string{"s1", "s2"} {
		r := newRig(t, terminal.Config{})
		p := newHoldingProxy(t, r.ts.URL)
		old := r.dialURL(p.url, 1, "s1")
		opened := old.open(1)
		old.input(1, 1, "before\r")
		old.output(1, "before\r")

		p.hold()
		old.input(1, 2, "held\r")
		p.waitHeld(t)
		start := time.Now()
		next := r.dialURL(p.url+"/?replaces="+old.hello.ConnectionID, 1, login)
		if d := time.Since(start); d > time.Second {
			t.Fatalf("the reconnect waited %v for the old connection", d)
		}
		p.release()
		time.Sleep(200 * time.Millisecond)
		if out := next.replay(opened.SessionID); !strings.Contains(out, "before") || strings.Contains(out, "held") {
			t.Fatalf("output after the reconnect: %q", out)
		}
		next.input(1, 1, "after\r")
		next.output(1, "after\r")
	}
}

// The path may return at the moment the page reconnects. Input either
// ran before the new connection was announced or never runs.
func TestHeldInputReleasedDuringReconnect(t *testing.T) {
	for i := range 40 {
		func() {
			r := newRig(t, terminal.Config{})
			p := newHoldingProxy(t, r.ts.URL)
			old := r.dialURL(p.url, 1, "s1")
			opened := old.open(1)
			p.hold()
			for seq := range uint64(200) {
				old.input(1, seq+1, "x")
			}
			p.waitHeld(t)
			time.Sleep(5 * time.Millisecond)
			var wg sync.WaitGroup
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 50 * time.Microsecond)
				p.trickle()
			})
			next := r.dialURL(p.url+"/?replaces="+old.hello.ConnectionID, 1, "s1")
			time.Sleep(20 * time.Millisecond) // what was accepted before reaches the shell
			probe := r.dial(1, "s1")
			first := probe.replay(opened.SessionID)
			wg.Wait()
			time.Sleep(30 * time.Millisecond)
			if last := next.replay(opened.SessionID); last != first {
				t.Fatalf("round %d: %d bytes ran before the reconnect, %d in the end", i, len(first), len(last))
			}
		}()
	}
}

// Only the named connection ends, and only for its own account.
func TestReconnectKeepsOtherConnections(t *testing.T) {
	r := newRig(t, terminal.Config{})
	old := r.dial(1, "s1")
	tab := r.dial(1, "s1")
	browser := r.dial(1, "s2")
	stranger := r.dial(2, "s3")
	alive := func(name string, c *conn) {
		t.Helper()
		if _, res := c.until(c.send(protocol.TypeSessionKeepalive, protocol.Empty{})); !res.OK {
			t.Fatalf("%s: %+v", name, res.Err)
		}
	}
	// Another account and a page that names nothing end no connection.
	r.dialURL(r.ts.URL+"/?replaces="+old.hello.ConnectionID, 2, "s3")
	r.dialURL(r.ts.URL+"/?replaces=", 1, "s1")
	r.dialURL(r.ts.URL+"/?replaces=unknown", 1, "s1")
	alive("old", old)

	next := r.dialURL(r.ts.URL+"/?replaces="+old.hello.ConnectionID, 1, "s1")
	select {
	case <-old.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the replaced connection is still open")
	}
	for name, c := range map[string]*conn{"next": next, "tab": tab, "browser": browser, "stranger": stranger} {
		alive(name, c)
	}
}
