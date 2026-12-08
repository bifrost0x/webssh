package realtime

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/bifrost0x/webssh/internal/principal"
)

// replacesParam is the query parameter of an upgrade with which a page
// names the connection it gave up.
const replacesParam = "replaces"

const (
	// replaceStopWait bounds the wait for the frame the previous
	// connection is handling.
	replaceStopWait = 10 * time.Second
	// replaceEndWait bounds the further wait until the previous connection
	// has returned its slot; a handler that ignores its cancelled context
	// does not hold up the page.
	replaceEndWait = time.Second
)

// endReplaced ends the connection the page names as its previous one, for
// the same account only. The id is random and known to that page alone, so
// no other tab or browser is affected. When it returns true the previous
// connection handles no further frame: input the network held back cannot
// reach a terminal after the page was told that it is connected again.
// False means a frame is still being handled; the page retries.
func (s *Server) endReplaced(r *http.Request, p principal.Principal) bool {
	id := r.URL.Query().Get(replacesParam)
	if id == "" {
		return true
	}
	for _, c := range s.sessions.all() {
		if c.sid == id && c.p.UserID == p.UserID {
			return c.endNow(r.Context())
		}
	}
	return true
}

// endNow closes the connection without waiting for the page, which no
// longer listens, and reports whether its read loop has ended.
func (c *Conn) endNow(ctx context.Context) bool {
	c.closeWith(websocket.StatusNormalClosure, "replaced")
	// Unblocks the read loop at once; a close of a TLS connection may
	// first wait for a peer that is gone.
	_ = c.raw.SetDeadline(time.Unix(1, 0))
	ctx, cancel := context.WithTimeout(ctx, replaceStopWait)
	defer cancel()
	select {
	case <-c.readDone:
	case <-ctx.Done():
		return false
	}
	end := time.NewTimer(replaceEndWait)
	defer end.Stop()
	select {
	case <-c.ended:
	case <-end.C:
	case <-ctx.Done():
	}
	return true
}

// serve runs c and then frees its slot, before c counts as ended.
func (s *Server) serve(ctx context.Context, c *Conn, release func()) {
	defer close(c.ended)
	defer release()
	c.run(ctx)
}

// slot returns the function that frees the slot of user, once.
func (s *Server) slot(user int64) func() {
	return sync.OnceFunc(func() { s.cap.release(user) })
}
