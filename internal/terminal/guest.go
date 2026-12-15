package terminal

import (
	"context"
	"strconv"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// GuestHosts decides whether the containers of owner's saved host may be
// opened and names one of them ("" when unknown); hosts.Service provides
// it. The answer is an error for any host but a detected Proxmox node
// with root as the login.
type GuestHosts interface {
	GuestName(ctx context.Context, owner int64, profileID string, vmid int) (string, error)
}

// guestPlan is the container a session runs in; vmid 0 is none. Such a
// session is a terminal only: SessionConn refuses it, since files, samples
// and operations would reach the Proxmox host and not the container.
type guestPlan struct {
	vmid int
	name string
}

// planGuest checks a request for a container. It never becomes a shell on
// the host: what cannot run in the container is refused.
func (m *Manager) planGuest(ctx context.Context, owner int64, req protocol.OpenTarget) (guestPlan, error) {
	if req.Guest == 0 {
		return guestPlan{}, nil
	}
	if req.ProfileID == "" || req.UseTmux || req.UseHerdr || req.Startup != nil {
		return guestPlan{}, invalid("A container opens only from a saved host, without tmux, Herdr or startup commands.")
	}
	if m.guests == nil || m.dialHost == nil {
		return guestPlan{}, fault.New(fault.NotAvailable, "")
	}
	name, err := m.guests.GuestName(ctx, owner, req.ProfileID, req.Guest)
	return guestPlan{vmid: req.Guest, name: name}, err
}

// openGuest runs the container's root shell as the program of the session.
// The number is the only variable part of the line.
func openGuest(ctx context.Context, h remoteHost, g guestPlan, rows, cols int) (client.Shell, error) {
	return h.commandShell(ctx, "/usr/sbin/pct enter "+strconv.Itoa(g.vmid), rows, cols)
}
