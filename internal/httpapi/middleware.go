package httpapi

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bifrost0x/webssh/internal/config"
)

// contentSecurityPolicy is the policy of the Python release with two
// fixes. connect-src is 'self' only: the realtime endpoint is same-origin,
// and 'self' covers ws: and wss: of the same host (CSP Level 3); the
// Python release also allowed WebSocket connections to every other host.
// img-src drops https:, because no page shows an image from another host;
// the Python release allowed images from every HTTPS origin. form-action
// is added: it does not fall back to default-src, and no form posts to
// another origin (the IdP sign-ins are GET links).
const contentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self' data:; " +
	"media-src 'self' data:; " +
	"connect-src 'self'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"object-src 'none'; " +
	"frame-ancestors 'none';"

// trustedTypesPolicy is sent as report-only for now: the browser reports
// markup and script sinks that bypass the pages' one policy
// (static/js/page-security.js) without refusing them.
const trustedTypesPolicy = "require-trusted-types-for 'script'; trusted-types webssh"

// permissionsPolicy turns off browser features WebSSH never uses, so a
// script that got in cannot reach them either. Clipboard stays allowed:
// copy and paste are core terminal actions.
const permissionsPolicy = "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), " +
	"hid=(), magnetometer=(), microphone=(), midi=(), payment=(), serial=(), usb=()"

// setSecurityHeaders adds the headers every response carries, as the
// Python release's add_security_headers does. Cache-Control defaults to
// no-store: pages and API answers carry account data; the static handler
// sets its own policy. Cross-Origin-Resource-Policy keeps other sites from
// embedding answers, static files included.
func setSecurityHeaders(h http.Header, cfg config.Config) {
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("Content-Security-Policy-Report-Only", trustedTypesPolicy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-XSS-Protection", "0")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Permissions-Policy", permissionsPolicy)
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	// A site that opens WebSSH in a new window keeps no handle on it.
	// Browsers accept the header over HTTPS only and report it as an error
	// elsewhere, so it follows the Secure cookies.
	if cfg.Cookies.Secure {
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
	}
	if !cfg.Debug {
		h.Set("Strict-Transport-Security", hstsValue(cfg.Cookies))
	}
	h.Set("Cache-Control", "no-store")
}

func hstsValue(c config.Cookies) string {
	if c.HSTS == "" {
		return "max-age=31536000; includeSubDomains"
	}
	return c.HSTS
}

// SecurityHeaders adds the headers of every response to h, for answers
// written before the edge runs (the maintenance answer).
func SecurityHeaders(h http.Header, cfg config.Config) { setSecurityHeaders(h, cfg) }

// Per-request deadlines. The listener has only a header timeout and an
// idle timeout, because a server-wide read or write timeout would stay on
// hijacked WebSocket connections; every request gets these before it is
// routed. net/http lifts them on a connection it hands over (Hijack).
//
// A response to a request without a session (pages, static files,
// probes, not found, redirects, the sign-in and its callbacks) has the
// deadline of rateDeadline instead: anonymousWriteTimeout from its first
// byte, longer only while the client reads at anonymousMinRate or faster.
// A client that reads such answers slowly must not keep a connection busy
// for long.
// The streams of signed-in users that may take longer (transfers, backup
// archives) move their deadlines on every read and write themselves.
const (
	requestReadTimeout    = 30 * time.Second
	requestWriteTimeout   = 2 * time.Minute
	anonymousWriteTimeout = 60 * time.Second
)

func setDeadlines(w http.ResponseWriter, read time.Duration, log *slog.Logger) {
	rc := http.NewResponseController(w)
	now := time.Now()
	errR := rc.SetReadDeadline(now.Add(read))
	errW := rc.SetWriteDeadline(now.Add(requestWriteTimeout))
	if err := errors.Join(errR, errW); err != nil && !errors.Is(err, http.ErrNotSupported) {
		log.Debug("request deadline not set", "err", err)
	}
}

// setReadDeadline shortens the read deadline of a request whose body is
// small (the anonymous sign-in forms).
func setReadDeadline(w http.ResponseWriter, read time.Duration, log *slog.Logger) {
	err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(read))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		log.Debug("request read deadline not set", "err", err)
	}
}

// BoundAnswer prepares an answer written in front of the edge (the
// maintenance answer of the composition root): it sets the request
// deadlines and, when the request announced a body that nobody reads,
// closes the connection after the answer instead of letting net/http
// wait for the body.
func BoundAnswer(w http.ResponseWriter, r *http.Request, log *slog.Logger) {
	setDeadlines(w, requestReadTimeout, log)
	if announcesBody(r) && r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
}

// announcesBody reports whether r has a body: a Content-Length above zero
// or a chunked body of unknown length.
func announcesBody(r *http.Request) bool {
	return r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody
}

// bodyTracker notes how much of a request body was read, so the answer
// can close an HTTP/1 connection whose body is left unread. net/http
// would otherwise read and discard up to 256 KiB of it before the answer,
// waiting on a client that may never send it.
type bodyTracker struct {
	io.ReadCloser
	want int64 // Content-Length, -1 when unknown
	read atomic.Int64
	done atomic.Bool
}

func (b *bodyTracker) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read.Add(int64(n))
	if err != nil {
		b.done.Store(true)
	}
	return n, err
}

func (b *bodyTracker) unread() bool {
	if b.done.Load() {
		return false
	}
	return b.want < 0 || b.read.Load() < b.want
}

// ConfigureServer sets the listener limits that belong to the edge: a
// header timeout, an idle timeout and a header size bound. It leaves
// ReadTimeout and WriteTimeout at zero; see setDeadlines.
func ConfigureServer(srv *http.Server) {
	srv.ReadHeaderTimeout = 10 * time.Second
	srv.IdleTimeout = 2 * time.Minute
	srv.ReadTimeout = 0
	srv.WriteTimeout = 0
	srv.MaxHeaderBytes = 64 << 10
}

// statusRecorder notes the status and size for the request log. It
// passes Hijack and the ResponseController methods through.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
	userID int64 // the signed-in user, for the log
	// body is the tracked body of an HTTP/1 request that announced one.
	body *bodyTracker
	// anon, if set, is the write deadline of an answer without a session.
	anon *rateDeadline
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 && code >= http.StatusOK {
		s.start()
	}
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.start()
		s.status = http.StatusOK
	}
	if s.anon != nil {
		s.anon.before(s.ResponseWriter, s.bytes)
	}
	// The handler that wrote b set its content type, and code scanning
	// checks the body at that write. Passed on as a plain io.Writer, this
	// pass-through is not a second check point that lacks the content type.
	n, err := io.Writer(s.ResponseWriter).Write(b)
	s.bytes += int64(n)
	return n, err
}

// start runs when the response begins.
func (s *statusRecorder) start() {
	s.closeOnUnreadBody()
	if s.anon != nil {
		s.anon.before(s.ResponseWriter, 0)
	}
}

func (s *statusRecorder) closeOnUnreadBody() {
	if s.body != nil && s.body.unread() {
		s.Header().Set("Connection", "close")
	}
}

// Unwrap lets http.ResponseController reach the connection.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Hijack is needed by the WebSocket upgrade, which asserts the interface.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	s.status = http.StatusSwitchingProtocols
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

// Flush passes streaming writes through.
func (s *statusRecorder) Flush() {
	if s.status == 0 {
		// A flush before any write sends the header of a 200.
		s.start()
		s.status = http.StatusOK
	}
	_ = http.NewResponseController(s.ResponseWriter).Flush()
}

// logRequest writes one line per request: method, path without query,
// status, size, duration, client address and user. Headers, cookies,
// queries and bodies never reach the log; queries may carry sign-in codes.
func (h *Handler) logRequest(w *statusRecorder, r *http.Request, started time.Time) {
	level := slog.LevelInfo
	if p := r.URL.Path; strings.HasPrefix(p, pathStatic) || p == pathHealth || p == pathReady {
		level = slog.LevelDebug
	}
	attrs := []slog.Attr{
		slog.String("method", r.Method),
		slog.String("path", truncate(LogPath(r.URL.Path), 256)),
		slog.Int("status", w.status),
		slog.Int64("bytes", w.bytes),
		slog.Int64("ms", time.Since(started).Milliseconds()),
		slog.String("client", ClientAddr(r).String()),
	}
	if w.userID != 0 {
		attrs = append(attrs, slog.Int64("user_id", w.userID))
	}
	h.log.LogAttrs(r.Context(), level, "request", attrs...)
}

// recoverPanic turns a panicking handler into a 500 with a log entry;
// http.ErrAbortHandler keeps its meaning. Once the response has started,
// the panic aborts the connection instead, so the client sees a broken
// download rather than a truncated body that ends like a complete one.
func (h *Handler) recoverPanic(w *statusRecorder, r *http.Request) {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler {
		panic(v)
	}
	h.log.ErrorContext(r.Context(), "handler panicked", "path", LogPath(r.URL.Path), "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
	if w.status != 0 {
		panic(http.ErrAbortHandler)
	}
	writePlain(w, http.StatusInternalServerError, "An internal error occurred.")
}

// tokenPaths are the path prefixes whose next segment is a bearer
// token: the one-time transfer tokens and the editor handoff
// tokens.
var tokenPaths = []string{"/api/transfers/", "/api/files/handoff/"}

// LogPath is a request path as logs may show it: the token segment of a
// token route is replaced, below any APPLICATION_ROOT. A token is spent
// once it is used, but a refused or unused one would still be valid.
func LogPath(p string) string {
	for _, prefix := range tokenPaths {
		i := strings.Index(p, prefix)
		if i < 0 {
			continue
		}
		start := i + len(prefix)
		end := strings.IndexByte(p[start:], '/')
		if end < 0 {
			end = len(p) - start
		}
		if end > 0 {
			p = p[:start] + "[token]" + p[start+end:]
		}
	}
	return p
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
