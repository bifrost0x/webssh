package terminal

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

type stubGuests struct{}

func (stubGuests) GuestName(_ context.Context, owner int64, id string, vmid int) (string, error) {
	if owner != 1 || id != "pve" || vmid != 101 {
		return "", fault.New(fault.InvalidValue, "This host does not offer containers.")
	}
	return "nextcloud", nil
}

type stubProfiles struct{}

func (stubProfiles) Resolve(context.Context, int64, string) (client.Target, error) {
	return client.Target{Hop: client.Hop{Host: "pve.lan", Port: 22, User: "root", Auth: client.Auth{KeyID: "k"}}}, nil
}

func guestRig(t *testing.T) *tmuxRig {
	t.Helper()
	r := newTmuxRig(t)
	r.m.guests, r.m.profiles, r.m.herdr = stubGuests{}, stubProfiles{}, allHerdr{}
	return r
}

type allHerdr struct{}

func (allHerdr) Overview(context.Context, int64, string) bool    { return true }
func (allHerdr) SessionMode(context.Context, int64, string) bool { return true }

func guestOpen(vmid int) protocol.TerminalOpen {
	return protocol.TerminalOpen{Ch: 1, RequestID: "r1", Rows: 24, Cols: 80,
		Target: protocol.OpenTarget{ProfileID: "pve", AuthType: protocol.AuthKey, Guest: vmid}}
}

func TestGuestRunsPctEnterAsTheProgram(t *testing.T) {
	r := guestRig(t)
	audit := &recordingAudit{}
	r.m.audit = audit
	peer := user(t, 1)
	res := openTmux(t, r, peer, guestOpen(101))
	h := r.host(t, 0)
	if len(h.started) != 1 || h.started[0] != "/usr/sbin/pct enter 101" || len(h.ran()) != 0 {
		t.Fatalf("started %q, ran %q", h.started, h.ran())
	}
	if i := res.Info; i.Guest != 101 || i.GuestName != "nextcloud" || i.ProfileID != "pve" || i.Herdr || i.UseHerdr || i.UseTmux {
		t.Fatalf("info %+v", i)
	}
	// Files, samples, operations and the Herdr overview all ask for the
	// connection here and would reach the host.
	if _, err := r.m.SessionConn(1, res.SessionID); fault.CodeOf(err) != fault.NotFound {
		t.Fatalf("connection of a container session: %v", err)
	}
	if werr := call(t, r.m, peer, protocol.TypeTerminalClose, protocol.SessionRef{SessionID: res.SessionID}, nil); werr != nil {
		t.Fatal(werr)
	}
	eventually(t, "closed audited", func() bool { ev, _ := audit.only("SSH_SESSION_CLOSED"); return len(ev) == 1 })
	events, kv := audit.only("SSH_SESSION_OPENED", "SSH_SESSION_CLOSED")
	for i := range events {
		if !strings.Contains(fmt.Sprint(kv[i]...), "guest101") {
			t.Errorf("%s lacks the container: %v", events[i], kv[i])
		}
	}
}

func TestGuestRefusals(t *testing.T) {
	with := func(change func(*protocol.OpenTarget)) protocol.TerminalOpen {
		req := guestOpen(101)
		change(&req.Target)
		return req
	}
	for name, req := range map[string]protocol.TerminalOpen{
		"other number": guestOpen(102),
		"negative":     guestOpen(-1),
		"typed host":   with(func(o *protocol.OpenTarget) { o.ProfileID, o.Host, o.Username = "", "pve.lan", "root" }),
		"tmux":         with(func(o *protocol.OpenTarget) { o.UseTmux = true }),
		"herdr":        with(func(o *protocol.OpenTarget) { o.UseHerdr = true }),
		"startup":      with(func(o *protocol.OpenTarget) { o.Startup = &protocol.Startup{Commands: "reboot"} }),
	} {
		r := guestRig(t)
		if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, req, nil); werr == nil || werr.Code != fault.InvalidValue {
			t.Errorf("%s: %+v", name, werr)
		}
		if len(r.hosts) != 0 {
			t.Errorf("%s: dialled", name)
		}
	}
	r := guestRig(t)
	r.m.guests = nil
	if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, guestOpen(101), nil); werr == nil || werr.Code != fault.NotAvailable {
		t.Errorf("without a provider: %+v", werr)
	}
}
