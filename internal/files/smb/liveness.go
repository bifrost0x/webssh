package smb

import (
	"net"
	"sync"
)

// watchedConn reports the first failed read of the transport. The
// receiver of the library reads the connection all the time, so a reset
// or closed connection shows here at once, before any request runs into
// it, and every read error ends the receiver and with it the session.
type watchedConn struct {
	net.Conn
	once sync.Once
	lost chan struct{}
}

func watch(c net.Conn) *watchedConn { return &watchedConn{Conn: c, lost: make(chan struct{})} }

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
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
