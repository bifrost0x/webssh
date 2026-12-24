package sharing

import (
	"context"
	json "encoding/json/v2"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// StepUpHeader carries the step-up grant of a request.
const StepUpHeader = "X-WebSSH-Step-Up"

const maxBody = 4 << 10

// StepUp consumes a step-up grant (provided by internal/auth/stepup).
type StepUp interface {
	Consume(ctx context.Context, p principal.Principal, action principal.Action, target, grant string) error
}

// HTTP serves the shares. The edge mounts it behind session, CSRF, origin
// and, for /admin, administrator checks; the handlers check again.
type HTTP struct {
	Service *Service
	StepUp  StepUp
	// Admin is ADMIN_PANEL_ENABLED; off answers 404 under /admin.
	Admin bool
	// Limited bounds how often an account may try to share, which tells it
	// whether a name exists.
	Limited func(r *http.Request, userID int64) bool
	Logger  *slog.Logger
}

// Register adds the routes to mux, relative to APPLICATION_ROOT.
func (h *HTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/host-shares", h.serve(h.list))
	mux.HandleFunc("POST /api/host-shares", h.serve(h.give))
	mux.HandleFunc("DELETE /api/host-shares/{id}", h.serve(h.end(false)))
	mux.HandleFunc("GET /admin/api/host-shares", h.serve(h.all))
	mux.HandleFunc("DELETE /admin/api/host-shares/{id}", h.serve(h.end(true)))
}

type handler func(r *http.Request, p principal.Principal) (any, error)

func (h *HTTP) serve(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body any
		p, err := principal.Require(r.Context())
		if err == nil {
			body, err = next(r, p)
		}
		status := http.StatusOK
		if err != nil {
			var code fault.Code
			var message string
			status, code, message = fault.Status(err)
			if code == fault.Internal || code == fault.StorageError {
				h.Logger.ErrorContext(r.Context(), "host share request failed", "error", err)
			}
			body = errorBody{Code: string(code), Reason: fault.ReasonOf(err), Error: message}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.MarshalWrite(w, body)
	}
}

type errorBody struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Reason  string `json:"reason,omitzero"`
	Error   string `json:"error"`
}

type okBody struct {
	Success bool `json:"success"`
}

func (h *HTTP) list(r *http.Request, p principal.Principal) (any, error) {
	on, err := h.Service.Enabled(r.Context())
	if err != nil {
		return nil, err
	}
	out := struct {
		Enabled  bool    `json:"enabled"`
		Given    []Share `json:"given"`
		Received []Share `json:"received"`
	}{Enabled: on, Received: []Share{}}
	if out.Given, err = h.Service.Given(r.Context(), p.UserID); err != nil {
		return nil, err
	}
	if on {
		if out.Received, err = h.Service.Received(r.Context(), p.UserID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type giveBody struct {
	HostID   string `json:"host_id"`
	Username string `json:"username"`
	Days     int    `json:"days"`
}

// GiveTarget is the step-up target of a share: a confirmation is good for
// this host and this account only.
func GiveTarget(hostID, username string) string { return hostID + ":" + username }

// give needs a step-up grant: a share hands the saved sign-in of a host on.
func (h *HTTP) give(r *http.Request, p principal.Principal) (any, error) {
	if h.Limited(r, p.UserID) {
		return nil, fault.New(fault.RateLimited, "")
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, fault.New(fault.InvalidRequest, "")
	}
	var body giveBody
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(raw) > maxBody || json.Unmarshal(raw, &body, json.RejectUnknownMembers(true)) != nil {
		return nil, fault.New(fault.InvalidRequest, "")
	}
	ctx := r.Context()
	if err := h.Service.CheckGive(ctx, p, body.HostID, body.Username, body.Days); err != nil {
		return nil, err
	}
	if err := h.StepUp.Consume(ctx, p, principal.ActionHostShare, GiveTarget(body.HostID, body.Username), r.Header.Get(StepUpHeader)); err != nil {
		return nil, err
	}
	sh, err := h.Service.Give(ctx, p, body.HostID, body.Username, body.Days)
	if err != nil {
		return nil, err
	}
	return struct {
		Success bool  `json:"success"`
		Share   Share `json:"share"`
	}{true, sh}, nil
}

func (h *HTTP) end(admin bool) handler {
	return func(r *http.Request, p principal.Principal) (any, error) {
		if admin && (!h.Admin || !p.IsAdmin) {
			return nil, errMissing
		}
		if err := h.Service.End(r.Context(), p, r.PathValue("id"), admin); err != nil {
			return nil, err
		}
		return okBody{true}, nil
	}
}

func (h *HTTP) all(r *http.Request, p principal.Principal) (any, error) {
	if !h.Admin || !p.IsAdmin {
		return nil, errMissing
	}
	shares, err := h.Service.All(r.Context())
	if err != nil {
		return nil, err
	}
	return struct {
		Shares []Share `json:"shares"`
	}{shares}, nil
}
