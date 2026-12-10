package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/principal"
)

// SessionValidator resolves a session cookie; internal/session provides
// it. Authenticate fails with authentication_required for every token that
// does not name a valid, unexpired session.
type SessionValidator interface {
	Authenticate(ctx context.Context, token string) (principal.Principal, error)
	// Check reports whether the session and the rights of p still stand:
	// principal.ErrRightsReduced for a lost administrator role,
	// authentication_required for an ended session.
	Check(ctx context.Context, p principal.Principal) error
}

// DataAccess admits the requests of an account that may change its data
// (accounts.Gate): a deletion drains the admitted ones and refuses new
// ones. Enter fails while the account is being deleted or after it was.
type DataAccess interface {
	Enter(userID int64) (release func(), err error)
}

// Options are the dependencies of the HTTP edge.
type Options struct {
	Config   config.Config
	Sessions SessionValidator
	// MAC derives the CSRF tokens (keyring purpose CSRF).
	MAC    MACer
	Assets *Assets
	// Renderer renders the error page; without it failures of page
	// requests are plain text.
	Renderer *Renderer
	// ErrorPageData returns the base data of the error page (theme, user)
	// for a request; optional.
	ErrorPageData func(r *http.Request) PageData
	Readiness     Readiness
	Logger        *slog.Logger
	// SignInRequired is called before a page request without a session
	// is sent to the sign-in page, so that the page can say why
	// (Flask-Login's login_message); optional.
	SignInRequired func(r *http.Request)
	// DataAccess holds every unsafe request of a signed-in account until
	// its handler returns; optional.
	DataAccess DataAccess
}

// Handler is the HTTP edge: it resolves the client address, applies the
// security headers, request limits, the session, the access level of the
// route and the CSRF and origin checks, and then dispatches to the
// handlers the capabilities registered on Mux.
type Handler struct {
	cfg      config.Config
	sessions SessionValidator
	mac      MACer
	renderer *Renderer
	pageData errorPageData
	log      *slog.Logger
	proxy    *proxyTrust
	hosts    *hostPolicy
	cop      *http.CrossOriginProtection
	session  cookieJar
	binding  cookieJar

	mux    *http.ServeMux
	access map[string]Access
	// streamed are the routes whose body the handler reads itself
	// (StreamBody).
	streamed map[string]bool
	// signedIn and anonymous bound the buffered bodies in flight, users
	// the share of one account within signedIn, sources the share of one
	// client source within anonymous.
	signedIn, anonymous *bodyBudget
	users               *shareBudgets[int64]
	sources             *shareBudgets[netip.Prefix]
	budgetWait          time.Duration
	// readTimeout is the read deadline of a request (requestReadTimeout),
	// anonWriteTimeout and anonMinRate the write deadline of an answer
	// to a request without a session (rateDeadline).
	readTimeout, anonWriteTimeout time.Duration
	anonMinRate                   int64
	ready                         *readiness
	// signInRequired: Options.SignInRequired.
	signInRequired func(r *http.Request)
	data           DataAccess

	lastHostLog atomic.Int64 // misdirected

	finish    sync.Once
	finishErr error
	filled    []string // catalog routes Finish found without a handler
}

// New builds the edge with the probes, static files, the realtime status
// route and the preview catalog registered. Capabilities add their routes
// on Mux before the first request.
func New(o Options) (*Handler, error) {
	if o.Sessions == nil || o.MAC == nil || o.Assets == nil {
		return nil, errors.New("httpapi: Sessions, MAC and Assets are required")
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	cfg := o.Config
	bindingCookie, err := bindingName(cfg.Cookies.SessionName, cfg.Cookies.RememberName)
	if err != nil {
		return nil, err
	}
	path := cookiePath(cfg.ApplicationRoot)
	h := &Handler{
		cfg: cfg, sessions: o.Sessions, mac: o.MAC, renderer: o.Renderer,
		pageData: o.ErrorPageData, log: log, signInRequired: o.SignInRequired, data: o.DataAccess,
		proxy:   newProxyTrust(cfg.Proxies.Hops, cfg.Proxies.CIDRs, log),
		hosts:   newHostPolicy(cfg.Origins),
		cop:     http.NewCrossOriginProtection(),
		session: cookieJar{name: cfg.Cookies.SessionName, path: path, secure: cfg.Cookies.Secure},
		binding: cookieJar{name: bindingCookie, path: path, secure: cfg.Cookies.Secure},
		mux:     http.NewServeMux(),
		access:  map[string]Access{},

		signedIn:  newBodyBudget(signedInBodyBudget),
		anonymous: newBodyBudget(anonymousBodyBudget), budgetWait: bodyBudgetWait,
		readTimeout: requestReadTimeout, anonWriteTimeout: anonymousWriteTimeout, anonMinRate: anonymousMinRate,
		users:   newUserBudgets(userBodyShare),
		sources: newSourceBudgets(sourceBodyShare),
	}
	if h.session.name == "" {
		return nil, errors.New("httpapi: the session cookie name is empty")
	}
	for _, rt := range catalogRoutes() {
		h.access[patternKey(rt.pattern)] = rt.access
	}
	for p := range droppedRoutes {
		h.access[patternKey(p)] = AccessGone
		h.mux.Handle(p, http.HandlerFunc(h.unwired))
	}
	h.mux.Handle("/socket.io/", http.HandlerFunc(gone))
	h.mux.Handle("/socket.io", http.HandlerFunc(gone))
	h.access[patternKey("/socket.io/")] = AccessGone
	h.access[patternKey("/socket.io")] = AccessGone

	h.ready = newReadiness(o.Readiness, log)
	h.mux.HandleFunc("GET "+pathHealth, health)
	h.mux.Handle("GET "+pathReady, h.ready)
	h.mux.Handle("GET "+pathStatic+"{path...}", newStatic(o.Assets))
	h.mux.HandleFunc("GET "+pathRealtimeState, h.realtimeStatus)
	return h, nil
}

// Mux is where capabilities register their routes, with patterns
// relative to the application root. Every pattern must be in the route
// catalog; a route the catalog does not know is refused.
func (h *Handler) Mux() *http.ServeMux { return h.mux }

// SessionCookie returns the writer of the session cookie for the sign-in
// flow.
func (h *Handler) SessionCookie() SessionCookie { return SessionCookie{jar: h.session} }

// Finish completes the routing: every catalog route without a handler
// answers 404 like a route that does not exist, so a capability that is
// not wired leaves nothing open. It returns the patterns it filled; the
// composition root refuses to start when there are any. ServeHTTP calls
// it before the first request. Registering routes afterwards is a
// programming error.
func (h *Handler) Finish() (filled []string, err error) {
	h.finish.Do(func() {
		defer func() {
			if v := recover(); v != nil {
				h.finishErr = fmt.Errorf("httpapi: complete the route catalog: %v", v)
			}
		}()
		for _, rt := range catalogRoutes() {
			if h.registered(rt.pattern) {
				continue
			}
			h.mux.Handle(rt.pattern, http.HandlerFunc(h.unwired))
			h.filled = append(h.filled, rt.pattern)
		}
	})
	return slices.Clone(h.filled), h.finishErr
}

// registered reports whether the mux already has a handler for exactly
// this catalog pattern.
func (h *Handler) registered(pattern string) bool {
	method, path := samplePath(pattern)
	req, err := http.NewRequest(method, "http://localhost"+path, nil)
	if err != nil {
		return false
	}
	_, got := h.mux.Handler(req)
	return got != "" && patternKey(got) == patternKey(pattern)
}

// ServeHTTP runs the pipeline in this order: client address, headers,
// deadlines, host name, admin panel gate, edge-answered routes, session, access level,
// origin, body limit and budget, CSRF, session again after a body, handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, err := h.Finish(); err != nil {
		h.log.Error("routing is incomplete", "err", err)
		writePlain(w, http.StatusInternalServerError, "An internal error occurred.")
		return
	}
	info := h.proxy.resolve(r)
	r = r.WithContext(withInfo(r.Context(), info))
	setSecurityHeaders(w.Header(), h.cfg.Debug)
	rec := &statusRecorder{ResponseWriter: w}
	if announcesBody(r) && r.ProtoMajor == 1 {
		rec.body = &bodyTracker{ReadCloser: r.Body, want: r.ContentLength}
		r.Body = rec.body
	}
	setDeadlines(rec, h.readTimeout, h.log)
	started := time.Now()
	defer h.logRequest(rec, r, started)
	defer h.recoverPanic(rec, r)
	h.serve(rec, r)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request) {
	handler, pattern := h.mux.Handler(r)
	dispatch := muxDispatch(h.mux, handler, BasePath(r))
	access := h.access[patternKey(pattern)]
	rec, _ := w.(*statusRecorder)
	if rec != nil && access != AccessUpgrade {
		// Until a session is found, every answer is an anonymous one:
		// static files, probes, not found, redirects, refusals and the
		// sign-in callbacks. Its write deadline counts from the first byte,
		// so that a slow identity provider does not eat into it, and moves
		// on while the client reads fast enough (rateDeadline).
		rec.anon = &rateDeadline{timeout: h.anonWriteTimeout, rate: h.anonMinRate, log: h.log}
	}
	if access != AccessProbe {
		if host, refused := refusedHost(r, h.hosts.allows); refused {
			h.misdirected(w, r, host)
			return
		}
	}
	if pattern == "" {
		// Not found, wrong method or a redirect to the clean path. A
		// browser that opens an unknown page gets the error page with a
		// link back; API calls, assets and other clients keep the plain
		// answer.
		if muxNotFound(handler) && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			!wantsJSON(r) && acceptsHTML(r) {
			h.fail(w, r, errNotFound, kindNotFound, "")
			return
		}
		dispatch(w, r)
		return
	}
	if adminGated(r.URL.Path) && !h.cfg.Accounts.AdminPanelEnabled {
		h.fail(w, r, errNotFound, "", "")
		return
	}
	switch access {
	case AccessGone, AccessUpgrade:
		dispatch(w, r)
		return
	case AccessProbe:
		dispatch(w, r)
		return
	case 0:
		h.log.Error("route is not in the catalog; refused", "pattern", pattern)
		h.fail(w, r, errNotFound, "", "")
		return
	}
	// The session, the access level and the origin are checked before the
	// body is read: none of them depends on it, and a request that is
	// refused makes the server buffer nothing.
	r, ok := h.authenticate(w, r, access)
	p, signedIn := principal.From(r.Context())
	if signedIn && rec != nil {
		rec.userID = p.UserID
		rec.anon = nil
	}
	if !ok {
		return
	}
	if !unsafeMethod(r.Method) {
		dispatch(w, r)
		return
	}
	if signedIn && h.data != nil {
		// Admitted before the body is read, so that a deletion of the
		// account waits for this request instead of racing its write.
		release, err := h.data.Enter(p.UserID)
		if err != nil {
			h.fail(w, r, err, "", "")
			return
		}
		defer release()
	}
	if err := h.originCheck(r); err != nil {
		h.fail(w, r, err, kindForbidden, "")
		return
	}
	var body []byte
	if !h.streamed[patternKey(pattern)] {
		limit := h.bodyLimit(r.URL.Path, access)
		if r.ContentLength > limit {
			h.tooLarge(w, r)
			return
		}
		reserved := bodyReservation(r, limit)
		release, ok := h.reserveBody(r, p, signedIn, reserved)
		if !ok {
			h.busy(w, r)
			return
		}
		defer release()
		if !signedIn {
			setReadDeadline(w, min(h.readTimeout, publicBodyReadTimeout), h.log)
		}
		b, ok, err := readBody(w, r, limit)
		if err != nil {
			// The client stopped sending or the read deadline passed.
			writePlain(w, http.StatusBadRequest, "The request body could not be read.")
			return
		}
		if !ok {
			h.tooLarge(w, r)
			return
		}
		body = b
	}
	if err := h.csrfCheck(r, body); err != nil {
		h.csrfFailed(w, r, pattern)
		return
	}
	if signedIn && access != AccessPublic && !h.streamed[patternKey(pattern)] && !h.stillAllowed(w, r, p, pattern) {
		return
	}
	dispatch(w, r)
}

// reserveBody reserves n bytes for the body of r: without a session from
// the source's share and then the anonymous budget, otherwise from the
// account's share and then the signed-in budget, both within one wait. The returned
// function gives the bytes back.
func (h *Handler) reserveBody(r *http.Request, p principal.Principal, signedIn bool, n int64) (func(), bool) {
	ctx := r.Context()
	deadline := time.Now().Add(h.budgetWait)
	if !signedIn {
		src := sourceKey(ClientAddr(r))
		if !h.sources.acquire(ctx, src, n, h.budgetWait) {
			return nil, false
		}
		if !h.anonymous.acquire(ctx, n, time.Until(deadline)) {
			h.sources.release(src, n)
			return nil, false
		}
		return func() {
			h.anonymous.release(n)
			h.sources.release(src, n)
		}, true
	}
	if !h.users.acquire(ctx, p.UserID, n, h.budgetWait) {
		return nil, false
	}
	if !h.signedIn.acquire(ctx, n, time.Until(deadline)) {
		h.users.release(p.UserID, n)
		return nil, false
	}
	return func() {
		h.signedIn.release(n)
		h.users.release(p.UserID, n)
	}, true
}

func unsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}
