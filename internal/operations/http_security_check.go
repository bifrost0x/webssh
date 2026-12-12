package operations

import (
	"net/http"

	"github.com/bifrost0x/webssh/internal/fault"
)

// SecurityCheckHTTP serves the check to administrators.
type SecurityCheckHTTP struct {
	InstanceHTTP *InstanceHTTP
	Facts        SecurityFacts
	HTTPS        func(*http.Request) bool
}

// Register adds the route relative to APPLICATION_ROOT.
func (h *SecurityCheckHTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/security-check", h.check)
}

func (h *SecurityCheckHTTP) check(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.InstanceHTTP.admin(w, r); !ok {
		return
	}
	c, err := h.Facts.SecurityCheck(r.Context())
	if err != nil {
		h.InstanceHTTP.fail(w, r, fault.Wrap(fault.StorageError, err, ""))
		return
	}
	if c.Profile != "homelab" && c.Profile != "production" {
		c.Profile = "unknown"
	}
	c.BrowserHTTPS = h.HTTPS != nil && h.HTTPS(r)
	writeJSON(w, http.StatusOK, c)
}
