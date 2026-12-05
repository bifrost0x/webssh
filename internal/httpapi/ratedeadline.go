package httpapi

import (
	"log/slog"
	"net/http"
	"time"
)

// anonymousMinRate is the slowest a client may read an answer without a
// session once anonymousWriteTimeout has passed: a terminal font (about
// 1.25 MB) still loads over a link of 4 KiB/s.
const anonymousMinRate = 4 << 10

// rateDeadline is the write deadline of an answer without a session. It
// lies timeout after the first byte and moves on while the client takes
// the answer at rate bytes per second or faster, so a large static file
// over a slow link is not cut off. A client that stops reading is cut off
// timeout after the last byte it took at the latest, and one that reads
// slower than rate once the bytes it took no longer cover the time.
type rateDeadline struct {
	timeout time.Duration
	rate    int64 // bytes per second
	log     *slog.Logger
	start   time.Time // the first byte
	set     time.Time // the deadline last set
}

// before sets the deadline for the next write, after written bytes; it
// touches the connection only when the deadline moves by a second (a
// quarter of timeout, if shorter) or more.
func (d *rateDeadline) before(w http.ResponseWriter, written int64) {
	now := time.Now()
	if d.start.IsZero() {
		d.start = now
	}
	at := now.Add(d.timeout)
	covered := time.Duration(written/d.rate)*time.Second + time.Duration(written%d.rate)*time.Second/time.Duration(d.rate)
	if limit := d.start.Add(d.timeout + covered); limit.Before(at) {
		at = limit
	}
	step := min(d.timeout/4, time.Second)
	if diff := at.Sub(d.set); !d.set.IsZero() && diff < step && diff > -step {
		return
	}
	d.set = at
	if err := http.NewResponseController(w).SetWriteDeadline(at); err != nil {
		d.log.Debug("request write deadline not set", "err", err)
	}
}
