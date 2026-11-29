package terminal

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// Quick SFTP names a saved host as the file manager sends it: the typed
// target with the host's jump host. Target resolves the jump host like
// terminal.open, its key or the password saved for it included, and
// keeps the rule that a host uses a jump host or a SOCKS5 proxy.
func TestFilesTargetUsesTheJumpHost(t *testing.T) {
	m := newManager(t, Config{}, &fakeShells{})
	m.routes = fakeRoutes{}
	m.saved = fakeSaved{"jump:pw": "saved-jump"}
	ctx := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s"})
	quick := func(mod func(*protocol.OpenTarget)) protocol.OpenTarget {
		r := protocol.OpenTarget{Host: "inner.test", Port: 22, Username: "u", AuthType: protocol.AuthKey, KeyID: "k-target"}
		mod(&r)
		return r
	}

	got, err := m.Target(ctx, 1, quick(func(r *protocol.OpenTarget) { r.JumpHostID = "key" }))
	if err != nil || len(got.Jumps) != 1 || got.Jumps[0].Host != "bastion.test" || got.Jumps[0].Auth.KeyID != "k1" ||
		got.Display.JumpHostID != "key" || got.Hop.Host != "inner.test" || got.Hop.Auth.KeyID != "k-target" {
		t.Fatalf("key jump host: %+v %v", got, err)
	}
	got, err = m.Target(ctx, 1, quick(func(r *protocol.OpenTarget) { r.JumpHostID, r.JumpSavedPassword = "pw", true }))
	if err != nil || len(got.Jumps) != 1 || got.Jumps[0].Auth.Password != "saved-jump" || got.Jumps[0].Auth.Guard == nil {
		t.Fatalf("saved jump password: %+v %v", got, err)
	}
	if _, err := m.Target(ctx, 1, quick(func(r *protocol.OpenTarget) { r.JumpHostID = "pw" })); err == nil ||
		!strings.Contains(err.Error(), "Jump host password or SSH key required") {
		t.Fatalf("jump host without its password: %v", err)
	}
	if _, err := m.Target(ctx, 1, quick(func(r *protocol.OpenTarget) { r.JumpHostID = "other" })); err == nil {
		t.Fatal("an unknown jump host was resolved")
	}
	if _, err := m.Target(ctx, 1, quick(func(r *protocol.OpenTarget) { r.JumpHostID, r.SOCKSProxyID = "key", "open" })); err == nil ||
		!strings.Contains(err.Error(), "either a jump host or a SOCKS5 proxy") {
		t.Fatalf("jump host and SOCKS5 proxy: %v", err)
	}
}
