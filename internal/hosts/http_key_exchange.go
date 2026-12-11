package hosts

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// KeyExchangeHTTP serves administrators how many saved hosts last used a
// classical key exchange, grouped by method, server version and cause
// (/admin/api/key-exchanges). It only reads and names no user, host or
// address. The edge mounts it as an admin route; the handler checks the
// administrator again, because the counts cover every user.
type KeyExchangeHTTP struct {
	Service *Service
	// Enabled is ADMIN_PANEL_ENABLED; off answers 404.
	Enabled bool
	Logger  *slog.Logger
}

// Register adds the route to mux, relative to APPLICATION_ROOT.
func (h *KeyExchangeHTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/key-exchanges", h.list)
}

type keyExchangeGroupJSON struct {
	KeyExchange   string `json:"key_exchange"`
	ServerVersion string `json:"server_version"`
	Cause         string `json:"cause"`
	Hosts         int    `json:"hosts"`
	// LastCheckedOn is a UTC date, not a time: a group of one host should
	// not tell when its owner connected.
	LastCheckedOn string `json:"last_checked_on"`
}

type keyExchangeReportJSON struct {
	Groups           []keyExchangeGroupJSON `json:"groups"`
	ClassicalHosts   int                    `json:"classical_hosts"`
	PostQuantumHosts int                    `json:"post_quantum_hosts"`
	Truncated        bool                   `json:"truncated"`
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
	out := keyExchangeReportJSON{Groups: make([]keyExchangeGroupJSON, 0, len(report.Classical)),
		ClassicalHosts: report.ClassicalHosts, PostQuantumHosts: report.PostQuantum, Truncated: report.Truncated}
	for _, g := range report.Classical {
		out.Groups = append(out.Groups, keyExchangeGroupJSON{KeyExchange: g.Method, ServerVersion: g.ServerVersion,
			Cause: g.Cause, Hosts: g.Hosts, LastCheckedOn: g.LastCheckedAt.UTC().Format(time.DateOnly)})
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
