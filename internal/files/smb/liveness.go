package smb

import (
	"net"
	"sync"
	"time"
)

// watchedConn reports the first failed read of the transport. The
// receiver of the library reads the connection all the time, so a reset
// or closed connection shows here at once, before any request runs into
// it, and every read error ends the receiver and with it the session.
type watchedConn struct {
	net.Conn
	// idle bounds a write that makes no progress (IOIdleTimeout). The
	// library waits for a started write after its request ended, for a
	// time of its own.
	idle time.Duration
	once sync.Once
	lost chan struct{}

	// mu guards the framing of what the server sent so far, which tells
	// a status on NEGOTIATE from one on SESSION_SETUP.
	mu    sync.Mutex
	head  [4]byte
	nhead int
	read  int64
}

func watch(c net.Conn, idle time.Duration) *watchedConn {
	return &watchedConn{Conn: c, idle: idle, lost: make(chan struct{})}
}

// SetWriteDeadline replaces the write timeout of the library, which renews
// it for every segment of a packet, by idle.
func (c *watchedConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		t = time.Now().Add(c.idle)
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.nhead += copy(c.head[c.nhead:], p[:n])
		c.read += int64(n)
		c.mu.Unlock()
	}
	if err != nil {
		c.once.Do(func() { close(c.lost) })
	}
	return n, err
}

// Done is closed when the source ended: closed, tainted or its connection
// lost. The source registry frees the slot of the source then.
func (b *Backend) Done() <-chan struct{} { return b.done }

// end closes Done once.
func (b *Backend) end() {
	b.endOnce.Do(func() {
		if b.done != nil {
			close(b.done)
		}
	})
}

// watchConn taints the backend when its connection is lost. The goroutine
// ends with the connection, which Close and taint close as well.
func (b *Backend) watchConn(lost <-chan struct{}) {
	go func() {
		<-lost
		b.taint()
	}()
}

// leftover records a temporary file that could not be deleted.
func (b *Backend) leftover(p string) { b.left.Add(p) }

// Leftovers implements files.LeftoverReporter.
func (b *Backend) Leftovers() []string { return b.left.List() }

// pastFirstFrame reports whether the server sent more than its first
// Direct TCP frame, the NEGOTIATE response: it cannot answer
// SESSION_SETUP before the client sent it, so a status in the first frame
// refused the negotiation.
func (c *watchedConn) pastFirstFrame() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nhead < len(c.head) {
		return false
	}
	first := int64(c.head[1])<<16 | int64(c.head[2])<<8 | int64(c.head[3])
	return c.read > int64(len(c.head))+first
}
