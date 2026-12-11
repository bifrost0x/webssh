package hosts

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// KeyExchangeHTTP serves administrators the saved hosts whose last
// connection used a classical key exchange (/admin/api/key-exchanges).
// It only reads. The edge mounts it as an admin route; the handler checks
// the administrator again, because the report names hosts of every user.
type KeyExchangeHTTP struct {
	Service *Service
	// Users maps user IDs to user names.
	Users func(ctx context.Context) (map[int64]string, error)
	// Enabled is ADMIN_PANEL_ENABLED; off answers 404.
	Enabled bool
	Logger  *slog.Logger
}

// Register adds the route to mux, relative to APPLICATION_ROOT.
func (h *KeyExchangeHTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/key-exchanges", h.list)
}

type keyExchangeHostJSON struct {
	UserID        int64  `json:"user_id"`
	User          string `json:"user"`
	ProfileID     string `json:"profile_id"`
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	KeyExchange   string `json:"key_exchange"`
	PostQuantum   bool   `json:"post_quantum"`
	ServerVersion string `json:"server_version"`
	Cause         string `json:"cause"`
	CheckedAt     string `json:"checked_at"`
}

type keyExchangeReportJSON struct {
	Hosts            []keyExchangeHostJSON `json:"hosts"`
	PostQuantumHosts int                   `json:"post_quantum_hosts"`
	Truncated        bool                  `json:"truncated"`
}

func (h *KeyExchangeHTTP) list(w http.ResponseWriter, r *http.Request) {
	if !h.Enabled {
		http.NotFound(w, r)
		return
	}
	if _, err := principal.RequireAdmin(r.Context()); err != nil {
		h.fail(w, r, err)
		return
	}
	report, err := h.Service.KeyExchangeReport(r.Context())
	if err != nil {
		h.fail(w, r, fault.Wrap(fault.StorageError, err, ""))
		return
	}
	names := map[int64]string{}
	if h.Users != nil {
		if names, err = h.Users(r.Context()); err != nil {
			h.fail(w, r, fault.Wrap(fault.StorageError, err, ""))
			return
		}
	}
	out := keyExchangeReportJSON{Hosts: make([]keyExchangeHostJSON, 0, len(report.Classical)),
		PostQuantumHosts: report.PostQuantum, Truncated: report.Truncated}
	for _, e := range report.Classical {
		out.Hosts = append(out.Hosts, keyExchangeHostJSON{UserID: e.UserID, User: names[e.UserID], ProfileID: e.ProfileID,
			Name: e.Name, Host: e.Host, Port: e.Port, KeyExchange: e.Method, PostQuantum: e.PostQuantum,
			ServerVersion: e.ServerVersion, Cause: e.Cause, CheckedAt: e.CheckedAt.UTC().Format(time.RFC3339)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *KeyExchangeHTTP) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code, message := fault.Status(err)
	if code == fault.Internal || code == fault.StorageError {
		h.logger().ErrorContext(r.Context(), "key exchange report failed", "error", err)
	}
	writeJSON(w, status, errorBody{Success: false, Code: string(code), Error: message})
}

func (h *KeyExchangeHTTP) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}
