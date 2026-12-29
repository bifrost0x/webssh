package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pystr"
	"github.com/bifrost0x/webssh/internal/session"
)

// maxLDAPFormBytes bounds the directory sign-in form (_MAX_LDAP_FORM_BYTES).
const maxLDAPFormBytes = 4096

// Texts of ldap_routes.py.
const (
	msgLDAPInvalid     = "Invalid username or password"
	msgLDAPUnavailable = "Directory sign-in is temporarily unavailable"
)

// DirectorySignIn is the directory form of the sign-in page,
// POST /login/ldap (PathLDAPLogin). Provider checks name and password
// against the directory (internal/auth/ldap): fault.AuthFailed for every
// refusal, fault.Unavailable when the directory gives no verdict, which
// does not count as a failed attempt.
type DirectorySignIn struct {
	Flow     *Flow
	Provider Provider
	// Active reports whether the security feature "ldap" is on; off
	// answers 404 like the Python feature gate.
	Active func(r *http.Request) bool
	// Rule is LDAP_LOGIN_RATE_LIMIT per source address.
	Rule Rule
	// Still confirms, after the generation was read, that the account still
	// has its directory identity (see ExternalSignIn.Still).
	Still func(ctx context.Context, userID int64) error
}

// Register adds the route relative to APPLICATION_ROOT.
func (d *DirectorySignIn) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+PathLDAPLogin, d.login)
}

func (d *DirectorySignIn) page(w http.ResponseWriter, r *http.Request, status int, msg string) {
	d.Flow.Pages.Login(w, r, status, LoginView{AuthSource: "ldap", LDAPError: msg, Username: r.PostFormValue("username")})
}

func (d *DirectorySignIn) login(w http.ResponseWriter, r *http.Request) {
	f := d.Flow
	if d.Active != nil && !d.Active(r) {
		http.NotFound(w, r)
		return
	}
	if f.signedIn(r) {
		f.redirect(w, r, f.url("/"))
		return
	}
	if r.ContentLength > maxLDAPFormBytes {
		d.page(w, r, http.StatusRequestEntityTooLarge, "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLDAPFormBytes)
	if err := r.ParseForm(); err != nil {
		d.page(w, r, http.StatusRequestEntityTooLarge, "")
		return
	}
	ctx := r.Context()
	ip := f.clientIP(r)
	presented, password := r.PostFormValue("username"), r.PostFormValue("password")
	username := pystr.Strip(presented)
	limited := func(endpoint, user string, after time.Duration) {
		if f.Audit != nil {
			f.Audit.RateLimitExceeded(endpoint, ip, user)
		}
		setRetryAfter(w, after)
		d.page(w, r, http.StatusTooManyRequests, msgTooManyLogins)
	}
	if f.Limits.Enabled {
		if ok, after := f.Limiter.Allow("ldap_login:"+SourceBucket(ip, f.ipPrefix(ctx)), d.Rule); !ok {
			limited("ldap_login", "", after)
			return
		}
	}
	var reservation []Reservation
	if f.Limits.Enabled {
		var ok bool
		var after time.Duration
		device, deviceUser := f.Devices.Trusted(r, DeviceLDAP, username)
		if reservation, ok, after = f.reserveUsername(ctx, "ldap_login", username, ip, device); !ok {
			limited("ldap_login_username", username, after)
			return
		}
		if device != "" {
			ctx = context.WithValue(ctx, knownDeviceKey{}, deviceUser)
		}
	}
	userID, err := d.Provider.Authenticate(ctx, presented, password)
	switch {
	case fault.Is(err, fault.RateLimited):
		f.Limiter.Release(reservation...)
		limited("ldap_login_username", username, fault.RetryAfter(err))
		return
	case fault.Is(err, fault.AuthFailed):
		if f.Audit != nil {
			f.Audit.Security("LDAP_LOGIN_REJECTED", "user", username, "ip", ip, "reason", "invalid_credentials_or_mapping")
		}
		d.page(w, r, http.StatusUnauthorized, msgLDAPInvalid)
		return
	case err != nil:
		f.Limiter.Release(reservation...)
		f.logger().ErrorContext(ctx, "directory sign-in unavailable", "error", err)
		if f.Audit != nil {
			f.Audit.Security("LDAP_LOGIN_UNAVAILABLE", "user", username, "ip", ip)
		}
		d.page(w, r, http.StatusServiceUnavailable, msgLDAPUnavailable)
		return
	}
	f.Limiter.Release(reservation...)
	switch err := d.finish(w, r, userID, username); {
	case fault.Is(err, fault.AuthFailed):
		if f.Audit != nil {
			f.Audit.Security("LDAP_LOGIN_REJECTED", "user", username, "ip", ip, "reason", "identity_unlinked")
		}
		d.page(w, r, http.StatusUnauthorized, msgLDAPInvalid)
	case err != nil:
		f.fail(w, r, err)
	}
}

// finish starts the pending sign-in of the verified directory account:
// the second factor when the account requires one, otherwise the session
// at once. The continuation is the root, as in the Python release. The
// browser becomes a known device for the submitted name, as after a local
// password.
func (d *DirectorySignIn) finish(w http.ResponseWriter, r *http.Request, userID int64, username string) error {
	f, ctx := d.Flow, r.Context()
	acc, err := f.Accounts.Get(ctx, userID)
	if err != nil {
		return err
	}
	if d.Still != nil {
		if err := d.Still(ctx, userID); err != nil {
			return err
		}
	}
	f.Devices.Remember(w, acc, DeviceLDAP, username)
	p := Pending{UserID: userID, Generation: acc.AuthGeneration, PrimaryMethod: d.Provider.Name(), Assurance: session.Basic,
		Remember: r.PostFormValue("remember") == "on", Continuation: SafeContinuation(r.URL.Query().Get("next"))}
	if acc.MFARequired {
		if err := f.pending().begin(ctx, f.binding(r), p); err != nil {
			return err
		}
		methods := f.methods(ctx, userID)
		if wantsJSON(r) {
			WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "mfa_required": true, "methods": methods})
			return nil
		}
		f.Pages.Login(w, r, http.StatusOK, LoginView{AuthSource: "ldap", MFARequired: true, MFAMethods: methods})
		return nil
	}
	if err := f.finalize(ctx, w, r, p, []string{p.PrimaryMethod}); err != nil {
		return err
	}
	f.redirect(w, r, PublicContinuation(f.Root, p.Continuation))
	return nil
}

// wantsJSON is request.accept_mimetypes.best == "application/json": the
// first media type of the Accept header with the highest quality.
func wantsJSON(r *http.Request) bool {
	best, bestQ := "", -1.0
	for part := range strings.SplitSeq(r.Header.Get("Accept"), ",") {
		media, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		for p := range strings.SplitSeq(params, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.TrimSpace(k) == "q" {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		if media = strings.ToLower(strings.TrimSpace(media)); media != "" && q > bestQ {
			best, bestQ = media, q
		}
	}
	return best == "application/json"
}

// knownDeviceKey marks the context of a directory sign-in from a browser
// with a valid known-device cookie for the submitted name; the value is
// the account the cookie was issued to.
type knownDeviceKey struct{}

// ReserveSubjectAttempt reserves one attempt of endpoint against the
// per-name ceiling (RATELIMIT_LOGIN_GLOBAL...) for a directory entry. The
// directory matches spellings of a name the name ceiling counts apart
// (full-width or mathematical letters under caseIgnoreMatch), so the
// ceiling is held per entry as well. A browser with a known-device cookie
// passes, as at the name ceiling. release gives the attempt back after a
// successful sign-in; failed attempts keep it. userID is the account
// the entry is linked to, 0 for none; the cookie counts only when it was
// issued to that account, so a name another account shares at the
// directory never lifts this entry's ceiling.
func (f *Flow) ReserveSubjectAttempt(ctx context.Context, endpoint, subject string, userID int64) (release func(), ok bool) {
	if !f.Limits.Enabled {
		return func() {}, true
	}
	if known, _ := ctx.Value(knownDeviceKey{}).(int64); known != 0 && known == userID {
		return func() {}, true
	}
	global := DefaultGlobalRule.Limit
	if f.Settings != nil {
		if _, b, _, err := f.Settings.LoginLimits(ctx); err == nil {
			global = b
		}
	}
	sum := sha256.Sum256([]byte(subject))
	res, ok, _ := f.Limiter.ReserveAccount(endpoint+":subject:"+hex.EncodeToString(sum[:16]), Rule{Limit: global, Window: time.Minute})
	if !ok {
		return nil, false
	}
	return func() { f.Limiter.Release(res) }, true
}
