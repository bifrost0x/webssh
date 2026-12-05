package httpapi

import (
	"container/list"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/bifrost0x/webssh/internal/config"
)

// MaxConnections bounds the HTTP connections the server holds at once,
// realtime connections included. The Python release had no setting for
// it (Gunicorn's gthread worker held at most 1000 connections); the bound
// is generous so that no existing installation reaches it, and keeps a
// flood of idle or slow connections from exhausting file descriptors and
// memory. At the bound a new connection replaces the connection that has
// been idle between two requests the longest; when none is idle, it waits
// and takes the place of the next connection that closes or finishes a
// response. Every response ends within its write deadline (setDeadlines;
// rateDeadline for answers without a session), so connections kept busy
// with slowly read answers cannot hold the places.
const MaxConnections = 4096

// PeerConnections bounds the connections of one client source (an IPv4
// address or an IPv6 /64), so that one client cannot hold MaxConnections
// with requests it keeps busy. It is above the 1000 connections Gunicorn
// held in all, so a proxy that the configuration does not name still gets
// as many connections as it got from the Python release.
const PeerConnections = 1024

// ConnLimits are the connection bounds of LimitListener.
type ConnLimits struct {
	// Max bounds all connections.
	Max int
	// PerPeer bounds the connections of one client source; 0 means no
	// bound.
	PerPeer int
	// Exempt, if set, reports the peers PerPeer does not apply to.
	Exempt func(netip.Addr) bool
}

// ConnLimitsFor returns the bounds for the proxy settings. With
// TRUSTED_PROXIES set, peers in TRUSTED_PROXY_CIDRS carry the connections
// of many clients and are not bound per source; without CIDRs the proxy's
// address is unknown, and every connection may come from it, so there is
// no bound per source at all. With TRUSTED_PROXIES=0 no proxy is trusted
// and the CIDRs exempt nobody.
func ConnLimitsFor(p config.Proxies) ConnLimits {
	l := ConnLimits{Max: MaxConnections, PerPeer: PeerConnections}
	switch {
	case p.Hops <= 0:
	case len(p.CIDRs) == 0:
		l.PerPeer = 0
	default:
		l.Exempt = newProxyTrust(p.Hops, p.CIDRs, nil).trusted
	}
	return l
}

// LimitListener returns a listener that holds at most limits.Max
// accepted connections at once. Its ConnState method must be the
// server's ConnState, so that it knows the idle connections.
//
// A connection that would exceed PerPeer replaces the longest idle
// connection of its source, or is closed at once when the source has
// none idle. One that would exceed Max replaces the longest idle
// connection of any source; when none is idle, it waits, and the next
// connection that turns idle is closed for it at once, so that a client
// sending its requests back to back cannot keep its place. A hijacked
// connection (a WebSocket) counts until it is closed.
func LimitListener(ln net.Listener, limits ConnLimits) *Listener {
	return &Listener{Listener: ln, limits: limits, peers: map[netip.Prefix]int{},
		freed: make(chan struct{}, 1), done: make(chan struct{})}
}

// Listener is the listener LimitListener returns.
type Listener struct {
	net.Listener
	limits ConnLimits

	mu    sync.Mutex
	open  int
	peers map[netip.Prefix]int
	idle  list.List // of *limitConn, longest idle first
	// waiting counts the connections admit holds back at Max, claimed
	// the idle connections already closed for them.
	waiting, claimed int

	// freed receives a signal when a connection closes or turns idle.
	freed     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		lc, err := l.admit(c)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if lc != nil {
			return lc, nil
		}
		_ = c.Close() // over PerPeer with nothing idle
	}
}

// admit counts c, closing idle connections to make room. It returns nil
// when c's source is at PerPeer without an idle connection, and
// net.ErrClosed when the listener closes while c waits.
func (l *Listener) admit(c net.Conn) (*limitConn, error) {
	src, bound := l.source(c)
	for {
		l.mu.Lock()
		var closing *limitConn
		switch {
		case bound && l.peers[src] >= l.limits.PerPeer:
			if closing = l.longestIdle(src, true); closing == nil {
				l.mu.Unlock()
				return nil, nil
			}
		case l.open >= l.limits.Max:
			if closing = l.longestIdle(netip.Prefix{}, false); closing == nil {
				l.waiting++
				l.mu.Unlock()
				closed := l.wait()
				l.mu.Lock()
				l.waiting--
				l.claimed = max(l.claimed-1, 0)
				l.mu.Unlock()
				if closed {
					return nil, net.ErrClosed
				}
				continue
			}
		default:
			l.open++
			if bound {
				l.peers[src]++
			}
			l.mu.Unlock()
			return &limitConn{Conn: c, l: l, src: src, bound: bound}, nil
		}
		l.mu.Unlock()
		// An idle connection may receive a request while it is closed;
		// the client retries it as after the server's idle timeout.
		_ = closing.Close()
	}
}

// wait blocks until a connection closes or turns idle, and reports
// whether the listener closed instead.
func (l *Listener) wait() bool {
	select {
	case <-l.freed:
		return false
	case <-l.done:
		return true
	}
}

// source returns the source c is counted under, and false when PerPeer
// does not apply to it.
func (l *Listener) source(c net.Conn) (netip.Prefix, bool) {
	if l.limits.PerPeer <= 0 {
		return netip.Prefix{}, false
	}
	a := peerAddr(c.RemoteAddr().String())
	if !a.IsValid() || (l.limits.Exempt != nil && l.limits.Exempt(a)) {
		return netip.Prefix{}, false
	}
	return sourceKey(a), true
}

// longestIdle returns the connection idle the longest, of src only when
// bySource is set. l.mu must be held.
func (l *Listener) longestIdle(src netip.Prefix, bySource bool) *limitConn {
	for e := l.idle.Front(); e != nil; e = e.Next() {
		c := e.Value.(*limitConn)
		if !bySource || (c.bound && c.src == src) {
			return c
		}
	}
	return nil
}

// ConnState tracks which connections are idle between two requests. Set
// it as the http.Server's ConnState.
func (l *Listener) ConnState(c net.Conn, state http.ConnState) {
	lc, ok := c.(*limitConn)
	if !ok || lc.l != l {
		return
	}
	l.mu.Lock()
	idle := state == http.StateIdle && !lc.closed
	if idle && l.waiting > l.claimed {
		l.claimed++
		// A connection waits for a place: this one gives up its own
		// before it can read another request.
		l.mu.Unlock()
		_ = lc.Close()
		return
	}
	switch {
	case idle && lc.idle == nil:
		lc.idle = l.idle.PushBack(lc)
	case !idle && lc.idle != nil:
		l.idle.Remove(lc.idle)
		lc.idle = nil
	}
	l.mu.Unlock()
	if idle {
		l.signal()
	}
}

func (l *Listener) release(c *limitConn) {
	l.mu.Lock()
	c.closed = true
	if c.idle != nil {
		l.idle.Remove(c.idle)
		c.idle = nil
	}
	l.open--
	if c.bound {
		if l.peers[c.src]--; l.peers[c.src] <= 0 {
			delete(l.peers, c.src)
		}
	}
	l.mu.Unlock()
	l.signal()
}

func (l *Listener) signal() {
	select {
	case l.freed <- struct{}{}:
	default:
	}
}

func (l *Listener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() { close(l.done) })
	return err
}

// limitConn frees its place on the first Close.
type limitConn struct {
	net.Conn
	l     *Listener
	src   netip.Prefix
	bound bool
	once  sync.Once

	// Guarded by l.mu.
	idle   *list.Element
	closed bool
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c) })
	return err
}

// CloseWrite passes the half close through: net/http uses it to send the
// answer to a request whose body it did not read before it closes the
// connection, so the client is not reset before it reads the answer.
func (c *limitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
