package httpapi

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/config"
)

// limited is a server behind LimitListener with the edge's settings.
type limited struct {
	addr string
	ln   *Listener
	// idle receives every connection that turns idle.
	idle chan net.Conn
}

// limitedServer serves "ok" (or handler) behind LimitListener.
func limitedServer(t *testing.T, limits ConnLimits, handler http.Handler) *limited {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if handler == nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	}
	s := &limited{addr: inner.Addr().String(), ln: LimitListener(inner, limits), idle: make(chan net.Conn, 64)}
	srv := &http.Server{Handler: handler, ConnState: func(c net.Conn, state http.ConnState) {
		s.ln.ConnState(c, state)
		if state == http.StateIdle {
			s.idle <- c
		}
	}}
	ConfigureServer(srv)
	go func() { _ = srv.Serve(s.ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return s
}

// keepAlive opens a connection, sends one request, reads the answer and
// returns once the server counts the connection as idle.
func (s *limited) keepAlive(t *testing.T) net.Conn {
	t.Helper()
	c := dial(t, s.addr)
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	select {
	case <-s.idle:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection did not turn idle")
	}
	return c
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// served sends one request on a new connection; the timeout only keeps a
// broken test from hanging.
func served(addr, path string) error {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get("http://" + addr + path)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// closedByServer reports whether the server closed c; the deadline only
// keeps a broken test from hanging.
func closedByServer(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := io.Copy(io.Discard, c)
	return err == nil
}

// waitHeldBack returns once ln holds a connection back at its bound.
func waitHeldBack(t *testing.T, ln *Listener) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		ln.mu.Lock()
		held := ln.waiting > 0
		ln.mu.Unlock()
		if held {
			return
		}
	}
	t.Fatal("no connection is held back")
}

// One client that fills every place with idle keep-alive connections
// (one request each, then silence) used to hold the server for the whole
// idle timeout. A new client now replaces the longest idle connection.
func TestIdleKeepAliveConnectionsDoNotLockOutNewClients(t *testing.T) {
	const slots = 4
	s := limitedServer(t, ConnLimits{Max: slots}, nil)
	var held []net.Conn
	for range slots {
		held = append(held, s.keepAlive(t))
	}
	if err := served(s.addr, "/"); err != nil {
		t.Fatalf("a new client is not served while %d idle keep-alive connections of another client are open: %v", slots, err)
	}
	if !closedByServer(held[0]) {
		t.Fatal("the longest idle connection was not closed")
	}
}

// A client that sends its requests back to back is never idle long
// enough to be replaced. While a new connection waits, a connection that
// finishes an answer gives up its place before it reads the next request.
func TestWaitingClientTakesThePlaceOfBackToBackRequests(t *testing.T) {
	started, release := make(chan struct{}, 2), make(chan struct{}, 2)
	s := limitedServer(t, ConnLimits{Max: 1}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			started <- struct{}{}
			<-release
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(func() { close(release) })
	busy := dial(t, s.addr)
	if _, err := busy.Write([]byte("GET /slow HTTP/1.1\r\nHost: x\r\n\r\nGET /slow HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	<-started
	done := make(chan error, 1)
	go func() { done <- served(s.addr, "/") }()
	waitHeldBack(t, s.ln)
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatalf("the waiting client was not served: %v", err)
	}
	br := bufio.NewReader(busy)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the first answer of the busy client: %v %v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = busy.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err = http.ReadResponse(br, nil)
	if ne, timeout := err.(net.Error); err == nil || timeout && ne.Timeout() {
		t.Fatalf("the busy connection was not closed after its answer: %v", err)
	}
}

// One source cannot hold more than PerPeer connections, also with
// connections that never turn idle; peers in Exempt can.
func TestPeerConnectionBound(t *testing.T) {
	s := limitedServer(t, ConnLimits{Max: 16, PerPeer: 2}, nil)
	for range 2 {
		// Half a request: the connection stays busy.
		if _, err := dial(t, s.addr).Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := served(s.addr, "/"); err == nil {
		t.Fatal("a third connection of the source was served")
	}

	exempt := limitedServer(t, ConnLimits{Max: 16, PerPeer: 2, Exempt: func(netip.Addr) bool { return true }}, nil)
	for range 2 {
		exempt.keepAlive(t)
	}
	if err := served(exempt.addr, "/"); err != nil {
		t.Fatalf("an exempt peer was bound: %v", err)
	}
}

// At its bound, a source's new connection replaces its own longest idle
// connection, so a browser keeps working.
func TestPeerConnectionBoundReplacesIdle(t *testing.T) {
	s := limitedServer(t, ConnLimits{Max: 16, PerPeer: 2}, nil)
	first := s.keepAlive(t)
	s.keepAlive(t)
	if err := served(s.addr, "/"); err != nil {
		t.Fatalf("a new connection of a source with idle connections was refused: %v", err)
	}
	if !closedByServer(first) {
		t.Fatal("the longest idle connection of the source was not closed")
	}
}

// A hijacked connection (a WebSocket) counts until it is closed and is
// never replaced.
func TestHijackedConnectionCounts(t *testing.T) {
	hijacked := make(chan net.Conn, 1)
	s := limitedServer(t, ConnLimits{Max: 1}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		hijacked <- c
	}))
	if _, err := dial(t, s.addr).Write([]byte("GET /ws HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	ws := <-hijacked
	done := make(chan error, 1)
	go func() { done <- served(s.addr, "/") }()
	waitHeldBack(t, s.ln)
	select {
	case err := <-done:
		t.Fatalf("a second connection was handled while the hijacked one is open: %v", err)
	default:
	}
	_ = ws.Close()
	if err := <-done; err != nil {
		t.Fatalf("the place of the closed hijacked connection was not freed: %v", err)
	}
}

func TestConnLimitsFor(t *testing.T) {
	proxy := netip.MustParsePrefix("10.0.0.0/8")
	for _, tc := range []struct {
		name    string
		p       config.Proxies
		perPeer int
		exempt  bool
	}{
		{"no proxy", config.Proxies{}, PeerConnections, false},
		{"proxy without CIDRs", config.Proxies{Hops: 1}, 0, false},
		{"proxy with CIDRs", config.Proxies{Hops: 1, CIDRs: []netip.Prefix{proxy}}, PeerConnections, true},
		// TRUSTED_PROXIES=0 trusts no proxy, so its CIDRs exempt nobody.
		{"CIDRs without a trusted proxy", config.Proxies{CIDRs: []netip.Prefix{proxy}}, PeerConnections, false},
	} {
		l := ConnLimitsFor(tc.p)
		if l.Max != MaxConnections || l.PerPeer != tc.perPeer {
			t.Errorf("%s: %+v", tc.name, l)
		}
		got := l.Exempt != nil && l.Exempt(netip.MustParseAddr("10.1.2.3"))
		if got != tc.exempt {
			t.Errorf("%s: proxy exempt %v, want %v", tc.name, got, tc.exempt)
		}
		if l.Exempt != nil && l.Exempt(netip.MustParseAddr("192.0.2.1")) {
			t.Errorf("%s: a client outside the CIDRs is exempt", tc.name)
		}
	}
}
