package terminal

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// adminOnlyVariants admits a Tailscale SSH attempt only for an
// administrator, as tailscale.Policy.UserMayUse does without
// TAILSCALE_SSH_ALLOWED_WEBSSH_USERS.
type adminOnlyVariants struct{ fakeVariants }

func (a *adminOnlyVariants) Prepare(ctx context.Context, at VariantAttempt) (client.Target, context.Context, func(), error) {
	if at.Target.Display.Tailscale && !at.User.IsAdmin {
		return client.Target{}, nil, nil, fault.New(fault.Forbidden, "Tailscale SSH is not enabled for this account")
	}
	return a.fakeVariants.Prepare(ctx, at)
}

func adminOnlyManager(t *testing.T) *Manager {
	t.Helper()
	m, err := New(Config{}, Deps{Shells: &fakeShells{}, Log: slog.New(slog.DiscardHandler), Variants: &adminOnlyVariants{},
		Quotas: testQuotas(t, 10, 5), TailscaleAllowed: func(p principal.Principal) bool { return p.IsAdmin }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	return m
}

func openTailscale(t *testing.T, m *Manager, peer *protocoltest.Peer, ch uint32, id string) protocol.TerminalOpened {
	t.Helper()
	req := openReq(ch, id)
	req.Target.AuthType, req.Target.Password, req.Target.Username = protocol.AuthTailscale, "", "root"
	var opened protocol.TerminalOpened
	if werr := call(t, m, peer, protocol.TypeTerminalOpen, req, &opened); werr != nil {
		t.Fatalf("open: %+v", werr)
	}
	return opened
}

// An administrator opens a Tailscale SSH terminal and is demoted. The page
// reconnects with the account's current rights; attaching to the old
// session checks the right as opening does, and is refused.
func TestDemotedAccountCannotAttachTailscaleTerminal(t *testing.T) {
	m := adminOnlyManager(t)
	admin := protocoltest.NewPeer(t, principaltest.Admin(1))
	opened := openTailscale(t, m, admin, 1, "ts1")
	ordinary := openReq(2, "plain")
	var plain protocol.TerminalOpened
	if werr := call(t, m, admin, protocol.TypeTerminalOpen, ordinary, &plain); werr != nil {
		t.Fatalf("open: %+v", werr)
	}
	m.PeerClosed(admin)

	demoted := protocoltest.NewPeer(t, principaltest.User(1))
	werr := call(t, m, demoted, protocol.TypeTerminalAttach, protocol.TerminalAttach{SessionID: opened.SessionID, Ch: 3}, nil)
	if werr == nil || werr.Code != fault.Forbidden {
		t.Fatalf("the demoted account attached to Tailscale SSH session %s: %+v", opened.SessionID, werr)
	}
	if werr := call(t, m, demoted, protocol.TypeTerminalAttach, protocol.TerminalAttach{SessionID: plain.SessionID, Ch: 4}, nil); werr != nil {
		t.Fatalf("ordinary session not attachable: %+v", werr)
	}
	again := protocoltest.NewPeer(t, principaltest.Admin(1))
	if werr := call(t, m, again, protocol.TypeTerminalAttach, protocol.TerminalAttach{SessionID: opened.SessionID, Ch: 5}, nil); werr != nil {
		t.Fatalf("administrator cannot attach: %+v", werr)
	}
}

// EndTailscale ends only the Tailscale SSH sessions of the account and
// tells the attached pages why.
func TestEndTailscaleEndsOnlyThoseSessions(t *testing.T) {
	m := adminOnlyManager(t)
	admin := protocoltest.NewPeer(t, principaltest.Admin(1))
	other := protocoltest.NewPeer(t, principaltest.Admin(2))
	ts := openTailscale(t, m, admin, 1, "ts1")
	kept := openTailscale(t, m, other, 1, "ts2")
	var plain protocol.TerminalOpened
	if werr := call(t, m, admin, protocol.TypeTerminalOpen, openReq(2, "plain"), &plain); werr != nil {
		t.Fatalf("open: %+v", werr)
	}
	if n := m.EndTailscale(1); n != 1 {
		t.Fatalf("ended %d sessions", n)
	}
	live := map[string]bool{}
	for _, s := range m.AdminSessions() {
		live[s.ID] = true
	}
	if live[ts.SessionID] || !live[plain.SessionID] || !live[kept.SessionID] {
		t.Fatalf("live sessions %v", live)
	}
	var told string
	for _, ev := range admin.Events(protocol.TypeTerminalClosed) {
		told += string(ev.Payload)
	}
	if !strings.Contains(told, reasonTailscaleRevoked) || !strings.Contains(told, ts.SessionID) {
		t.Fatalf("owner was told %q", told)
	}
}

// demotionDuringOpen plays a demotion at the last grant check of an open:
// the account's connection closes and EndTailscale runs while the session
// is not yet registered.
type demotionDuringOpen struct {
	m     *Manager
	peer  *protocoltest.Peer
	calls int
}

func (d *demotionDuringOpen) Overview(context.Context, int64, string) bool {
	if d.calls++; d.calls == 2 {
		d.peer.Close()
		d.m.EndTailscale(1)
	}
	return true
}

func (d *demotionDuringOpen) SessionMode(context.Context, int64, string) bool { return false }

// A Tailscale SSH terminal whose open overlaps a demotion does not outlive
// it. A demotion closes the account's connections before EndTailscale
// looks; a session registered after that look is ended by the open, whose
// attach finds the connection gone (Manager.peer checks it under the lock
// that registration takes).
func TestTailscaleOpenDuringDemotionEnds(t *testing.T) {
	profiles := fakeProfiles{"p1": {Owner: 1, Hop: client.Hop{Host: "node", Port: 22, User: "tsuser"},
		Display: client.Display{Tailscale: true}}}
	m := variantManager(t, &fakeShells{}, &fakeVariants{}, profiles)
	admin := protocoltest.NewPeer(t, principaltest.Admin(1))
	m.herdr = &demotionDuringOpen{m: m, peer: admin}
	req := protocol.TerminalOpen{Ch: 1, RequestID: "ts", Rows: 24, Cols: 80, Target: protocol.OpenTarget{ProfileID: "p1", AuthType: "password"}}
	werr := call(t, m, admin, protocol.TypeTerminalOpen, req, nil)
	if werr == nil {
		t.Fatal("the open succeeded after the demotion")
	}
	if d := m.herdr.(*demotionDuringOpen); d.calls != 2 {
		t.Fatalf("overview asked %d times, err %+v", d.calls, werr)
	}
	eventually(t, "no live session", func() bool { return len(m.AdminSessions()) == 0 })
}
