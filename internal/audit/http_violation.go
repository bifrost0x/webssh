package audit

import (
	"io"
	"net/http"
	"regexp"
	"strings"

	json "encoding/json/v2"

	"github.com/bifrost0x/webssh/internal/principal"
)

// Violations records what a signed-in browser refused under the page's
// Content-Security-Policy (static/js/page-security.js): an injected
// script, or markup written past the Trusted Types policy. The route sits
// behind session, CSRF and origin checks like every other one, so nobody
// without an account can write audit lines.
type Violations struct {
	Logger *Logger
	// Allow bounds the lines one account can write; nil allows all. A
	// refused report is dropped: the page does not retry.
	Allow func(userID int64) bool
}

// Register adds the route relative to APPLICATION_ROOT.
func (h *Violations) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/account/policy-violations", h.report)
}

type violation struct {
	Mode      string `json:"mode"`
	Directive string `json:"directive"`
	Blocked   string `json:"blocked"`
	Source    string `json:"source"`
	Line      int64  `json:"line"`
	Page      string `json:"page"`
}

var directiveName = regexp.MustCompile(`^[a-z][a-z-]{1,40}$`)

const maxViolationField = 200

func (h *Violations) report(w http.ResponseWriter, r *http.Request) {
	p, err := principal.RequireAllowingRecovery(r.Context())
	if err != nil {
		http.Error(w, "", http.StatusUnauthorized)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	var v violation
	if err != nil || json.Unmarshal(raw, &v, json.RejectUnknownMembers(true)) != nil ||
		(v.Mode != "enforce" && v.Mode != "report") || !directiveName.MatchString(v.Directive) || v.Line < 0 ||
		max(len(v.Blocked), len(v.Source), len(v.Page)) > maxViolationField {
		http.Error(w, "", http.StatusBadRequest)
		return
	}
	if h.Allow == nil || h.Allow(p.UserID) {
		h.Logger.Event(Warning, "CSP_VIOLATION", F("user", p.Username), F("user_id", p.UserID), F("ip", p.ClientIP),
			F("mode", v.Mode), F("directive", v.Directive), F("blocked", strings.ToValidUTF8(v.Blocked, "?")),
			F("source", strings.ToValidUTF8(v.Source, "?")), F("line", v.Line), F("page", strings.ToValidUTF8(v.Page, "?")))
	}
	w.WriteHeader(http.StatusNoContent)
}
