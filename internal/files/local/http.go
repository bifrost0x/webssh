package local

import (
	json "encoding/json/v2"
	"net/http"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// StatusPath is the administration route of the local sources.
const StatusPath = "GET /admin/api/local-sources"

// HTTP serves the read-only administration view of the local sources.
type HTTP struct {
	Service *Service
	// Enabled is ADMIN_PANEL_ENABLED; off answers 404.
	Enabled bool
	// Configured is whether LOCAL_SOURCES_FILE is set.
	Configured bool
}

// Register adds the route relative to APPLICATION_ROOT.
func (h *HTTP) Register(mux *http.ServeMux) { mux.HandleFunc(StatusPath, h.status) }

type statusJSON struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Mode     string   `json:"mode"`
	Marker   string   `json:"marker"`
	State    string   `json:"state"`
	Checked  string   `json:"checked_at,omitzero"`
	Stuck    int64    `json:"hanging_calls"`
	MountRO  bool     `json:"mounted_read_only"`
	Reason   string   `json:"state_reason,omitzero"`
	Folder   string   `json:"state_folder,omitzero"`
	Accounts int      `json:"granted_users"`
	Roles    []string `json:"roles"`
}

func (h *HTTP) status(w http.ResponseWriter, r *http.Request) {
	if !h.Enabled {
		http.NotFound(w, r)
		return
	}
	if _, err := principal.RequireAdmin(r.Context()); err != nil {
		status, code, message := fault.Status(err)
		writeJSON(w, status, map[string]any{"success": false, "code": code, "error": message})
		return
	}
	out := []statusJSON{}
	for _, st := range h.Service.Statuses(r.Context()) {
		j := statusJSON{ID: st.ID, Name: st.Name, Path: st.Path, Mode: modeName(st.ReadOnly), Marker: st.Marker,
			State: string(st.State), Stuck: st.Stuck, MountRO: st.MountedReadOnly, Reason: st.Reason,
			Folder: st.Folder}
		if !st.Checked.IsZero() {
			j.Checked = st.Checked.UTC().Format(time.RFC3339)
		}
		if src := h.Service.byID[st.ID]; src != nil {
			j.Accounts = len(src.Def.Grants.users)
			j.Roles = src.Def.Grants.roles
		}
		if j.Roles == nil {
			j.Roles = []string{}
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": h.Configured, "sources": out})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, body)
}
