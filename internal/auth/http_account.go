package auth

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/session"
	"github.com/bifrost0x/webssh/internal/store"
)

func (f *Flow) registrationState(r *http.Request) (ongoing, bootstrap bool, err error) {
	if f.Settings != nil {
		if ongoing, err = f.Settings.RegistrationEnabled(r.Context()); err != nil {
			return false, false, err
		}
	}
	bootstrap, err = f.bootstrapOpen(r.Context())
	return ongoing, bootstrap, err
}

func (f *Flow) registerPage(w http.ResponseWriter, r *http.Request) {
	ongoing, bootstrap, err := f.registrationState(r)
	switch {
	case err != nil:
		f.fail(w, r, err)
	case !ongoing && !bootstrap:
		f.AddFlash(r, Flash{"error", msgRegistrationOff})
		f.redirect(w, r, f.url("/login"))
	case f.signedIn(r):
		f.redirect(w, r, f.url("/"))
	case f.refuseAwaitingAdmin(w, r):
	case f.refuseFirstAccount(w, r, bootstrap, ""):
	default:
		flashes := f.TakeFlashes(r)
		if bootstrap {
			// A fresh instance sends every first visit here; the sign-in
			// request that led to it has no meaning before an account exists.
			flashes = slices.DeleteFunc(flashes, func(m Flash) bool { return m.Message == MsgSignInRequired })
		}
		f.Pages.Register(w, r, http.StatusOK, FormView{Flashes: flashes, FirstAccount: bootstrap, RegistrationStaysOpen: ongoing})
	}
}

// refuseAwaitingAdmin sends a visitor of the registration form to the
// sign-in page, which names webssh create-admin, while every registration
// would be refused (awaitingAdmin). A failed check shows the form: the
// registration itself still refuses the first account.
func (f *Flow) refuseAwaitingAdmin(w http.ResponseWriter, r *http.Request) bool {
	awaiting, err := f.awaitingAdmin(r.Context())
	if err != nil || !awaiting {
		return false
	}
	f.redirect(w, r, f.url("/login"))
	return true
}

func (f *Flow) register(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ongoing, bootstrap, err := f.registrationState(r)
	switch {
	case err != nil:
		f.fail(w, r, err)
		return
	case !ongoing && !bootstrap:
		f.AddFlash(r, Flash{"error", msgRegistrationOff})
		f.redirect(w, r, f.url("/login"))
		return
	case f.signedIn(r):
		f.redirect(w, r, f.url("/"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if f.refuseFirstAccount(w, r, bootstrap, r.PostFormValue("username")) {
		return
	}
	ip := f.clientIP(r)
	if f.Limits.Enabled {
		if ok, after := f.Limiter.Allow("register:"+SourceBucket(ip, f.ipPrefix(ctx)), f.Limits.Default); !ok {
			if f.Audit != nil {
				f.Audit.RateLimitExceeded("register", ip, "")
			}
			setRetryAfter(w, after)
			f.Pages.Register(w, r, http.StatusTooManyRequests, FormView{Flashes: []Flash{{"error", "Too many registration attempts. Please try again later."}}, FirstAccount: bootstrap, RegistrationStaysOpen: ongoing})
			return
		}
	}
	username, password := r.PostFormValue("username"), r.PostFormValue("password")
	if password != r.PostFormValue("confirm_password") {
		f.Pages.Register(w, r, http.StatusOK, FormView{Flashes: []Flash{{"error", "Passwords do not match"}}, FirstAccount: bootstrap, RegistrationStaysOpen: ongoing})
		return
	}
	// Without the browser bootstrap the ordinary registration never
	// creates the first account, which would become administrator.
	acc, err := f.Accounts.Create(ctx, accounts.CreateRequest{Username: username, Password: password, FirstOnly: !ongoing,
		NotFirst: f.untrustedHost(r) || !bootstrap})
	if err != nil {
		_, code, msg := fault.Status(err)
		if code != fault.InvalidValue && code != fault.Forbidden {
			f.fail(w, r, err)
			return
		}
		if f.Audit != nil {
			f.Audit.Registration(username, false, ip)
		}
		f.Pages.Register(w, r, http.StatusOK, FormView{Flashes: []Flash{{"error", msg}}, FirstAccount: bootstrap, RegistrationStaysOpen: ongoing})
		return
	}
	p := Pending{UserID: acc.ID, Generation: acc.AuthGeneration, PrimaryMethod: f.Password.Name(), Assurance: session.Basic, Continuation: "/"}
	if err := f.finalize(ctx, w, r, p, []string{p.PrimaryMethod}); err != nil {
		f.fail(w, r, err)
		return
	}
	if f.Audit != nil {
		f.Audit.Registration(username, true, ip)
	}
	f.AddFlash(r, Flash{"success", "Account created successfully!"})
	f.redirect(w, r, f.url("/"))
}

var errSessionGone = fault.New(fault.AuthenticationNeeded, "")

// passwordAccount returns the signed-in local account; directory- and
// GitHub-managed accounts get 403 as in the Python release.
func (f *Flow) passwordAccount(w http.ResponseWriter, r *http.Request) (principal.Principal, accounts.Account, bool) {
	p, err := principal.Require(r.Context())
	if err != nil {
		if fault.Is(err, fault.AuthenticationNeeded) {
			f.redirect(w, r, f.url("/login"))
		} else {
			f.fail(w, r, err)
		}
		return p, accounts.Account{}, false
	}
	acc, err := f.Accounts.Get(r.Context(), p.UserID)
	if err == nil && acc.Managed != accounts.ManagedLocal {
		err = fault.New(fault.Forbidden, "")
	}
	if err != nil {
		f.fail(w, r, err)
		return p, accounts.Account{}, false
	}
	return p, acc, true
}

func (f *Flow) passwordPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := f.passwordAccount(w, r); ok {
		f.Pages.ChangePassword(w, r, http.StatusOK, FormView{Flashes: f.TakeFlashes(r)})
	}
}

// maxPasswordBytes is local.MaxPasswordBytes, which this package must not
// import; a test keeps the two equal.
const maxPasswordBytes = 1024

// passwordProblem checks the change-password form in the Python order.
func (f *Flow) passwordProblem(r *http.Request, userID int64, username, current, next, confirm string) (string, error) {
	ok, err := f.Passwords.Matches(r.Context(), userID, current)
	switch {
	case err != nil:
		return "", err
	case !ok:
		return "Current password is incorrect", nil
	case next != confirm:
		return "New passwords do not match", nil
	case utf8.RuneCountInString(next) < 8:
		return "New password must be at least 8 characters", nil
	case len(next) > maxPasswordBytes || !utf8.ValidString(next):
		return "New password must not exceed 1024 bytes when encoded as UTF-8", nil
	case next == current:
		return "New password must be different from current password", nil
	}
	// The remaining rules (common password, user name) with their own text.
	if _, msg := f.Passwords.ValidateNew(username, next); msg != "" {
		return "New p" + strings.TrimPrefix(msg, "P"), nil
	}
	return "", nil
}

// changePassword stores the new password, raises the account's
// generation and ends every session of the account in one transaction;
// this browser continues with a new session that keeps the sign-in's
// methods, assurance and expiry (invalidate_user_authentication with
// preserve_current_browser).
func (f *Flow) changePassword(w http.ResponseWriter, r *http.Request) {
	p, acc, ok := f.passwordAccount(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	ip := f.clientIP(r)
	show := func(msg string) {
		f.Pages.ChangePassword(w, r, http.StatusOK, FormView{Flashes: []Flash{{"error", msg}}})
	}
	if f.Limits.Enabled {
		okIP, afterIP := f.Limiter.Allow("change_password:"+SourceBucket(ip, f.ipPrefix(ctx)), f.Limits.Login)
		okUser, afterUser := f.Limiter.AllowAccount("change_password_account:user:"+strconv.FormatInt(p.UserID, 10), f.Limits.Login)
		okUserIP, afterUserIP := f.Limiter.Allow("change_password_account:ip:"+SourceBucket(ip, f.ipPrefix(ctx)), f.Limits.Login)
		if !okIP || !okUser || !okUserIP {
			if f.Audit != nil {
				f.Audit.RateLimitExceeded("change_password", ip, p.Username)
			}
			setRetryAfter(w, max(afterIP, afterUser, afterUserIP))
			f.Pages.ChangePassword(w, r, http.StatusTooManyRequests, FormView{Flashes: []Flash{{"error", "Too many attempts. Please try again later."}}})
			return
		}
	}
	current, next := r.PostFormValue("current_password"), r.PostFormValue("new_password")
	problem, err := f.passwordProblem(r, p.UserID, p.Username, current, next, r.PostFormValue("confirm_password"))
	if err == nil && problem != "" {
		show(problem)
		return
	}
	var hash string
	if err == nil {
		hash, err = f.Passwords.Hash(ctx, next)
	}
	cur, err2 := f.Sessions.Lookup(ctx, p.SessionID)
	if err == nil {
		err = err2
	}
	if err == nil {
		err = f.confirm(ctx, p.UserID)
	}
	if fault.Is(err, fault.AuthenticationNeeded) {
		f.redirect(w, r, f.url("/login"))
		return
	}
	if err != nil {
		f.fail(w, r, err)
		return
	}
	device := f.Devices.Presented(r, p.UserID)
	var revs []principal.Revocation
	var fresh session.Session
	var token string
	var gen int64
	err = f.DB.Write(ctx, func(tx *store.Tx) error {
		if err := f.Passwords.StoreTx(ctx, tx, p.UserID, hash); err != nil {
			return err
		}
		var err error
		if gen, err = f.Accounts.PasswordChangedTx(ctx, tx, p.UserID, hash); err != nil {
			return err
		}
		if revs, err = f.Sessions.RevokeUserTx(ctx, tx, p.UserID, principal.ReasonPasswordChanged, ""); err != nil {
			return err
		}
		// The browser's own session must still exist inside this
		// transaction; a session ended meanwhile is not brought back.
		if !slices.ContainsFunc(revs, func(r principal.Revocation) bool { return r.SessionID == p.SessionID }) {
			return errSessionGone
		}
		fresh, token, err = f.Sessions.IssueTx(ctx, tx, session.IssueRequest{
			UserID: p.UserID, Generation: gen, PrimaryMethod: cur.PrimaryMethod, Methods: cur.Methods,
			Assurance: cur.Assurance, Remember: cur.Remember, StrongAt: cur.StrongAt, ExpiresAt: cur.ExpiresAt,
			AuthenticatedAt: cur.AuthenticatedAt,
		})
		return err
	})
	if err != nil {
		f.Cookie.Clear(w)
		if fault.Is(err, fault.AuthenticationNeeded) {
			f.redirect(w, r, f.url("/login"))
			return
		}
		f.logger().WarnContext(ctx, "Password change session rotation failed", "user", acc.Username, "code", string(fault.CodeOf(err)))
		f.fail(w, r, fault.Wrap(fault.StorageError, err, ""))
		return
	}
	f.Sessions.Publish(revs)
	var expires time.Time
	if fresh.Remember {
		expires = fresh.ExpiresAt
	}
	f.Cookie.Set(w, token, expires)
	// The new generation voids the known-device cookie of this browser,
	// which has just proven the password and stays signed in.
	f.Devices.Reissue(w, accounts.Account{ID: p.UserID, AuthGeneration: gen}, device)
	if f.Audit != nil {
		f.Audit.PasswordChange(acc.Username, true, ip)
	}
	f.AddFlash(r, Flash{"success", "Password updated successfully"})
	f.redirect(w, r, f.url("/"))
}
