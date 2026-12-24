package terminal

import (
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// The audit log answers who connected to which host, from where and when:
// one line when a terminal session opens, one when it ends, and one when a
// connection attempt fails. Host, user and address pass the audit writer's
// escaping like every other value.

// routeName names how the target was reached.
func routeName(t client.Target) string {
	switch {
	case t.Display.Tailscale:
		return "tailscale"
	case t.Variant != nil && t.Variant.Relay:
		return "gateway"
	case len(t.Jumps) > 0 && t.Proxy != nil:
		return "jump_socks5"
	case len(t.Jumps) > 0:
		return "jump"
	case t.Proxy != nil:
		return "socks5"
	}
	return "direct"
}

func targetKV(t client.Target) []any {
	kv := []any{"host", t.Hop.Host, "port", t.Hop.Port, "ssh_user", t.Hop.User, "route", routeName(t)}
	if len(t.Jumps) > 0 {
		kv = append(kv, "jump_host", t.Jumps[0].Host)
	}
	return kv
}

func (m *Manager) auditOpened(p principal.Principal, t client.Target, s *Session, info protocol.SessionInfo, reattach bool) {
	if m.audit == nil {
		return
	}
	kv := append([]any{"user", p.Username, "user_id", p.UserID, "ip_address", p.AuditIP(), "session_id", s.id},
		targetKV(t)...)
	kv = append(kv, "auth", string(info.AuthType))
	if info.KeyID != "" {
		kv = append(kv, "key_id", info.KeyID)
	}
	if s.tmux != nil {
		kv = append(kv, "tmux_session", s.tmux.name, "tmux_reattach", reattach)
	}
	if info.Guest != 0 {
		kv = append(kv, "guest", info.Guest)
	}
	if info.KeyExchange != "" {
		kv = append(kv, "kex", info.KeyExchange)
	}
	if s.share != nil {
		kv = append(kv, "shared_by", s.share.ownerName, "share_id", s.share.id)
	}
	s.auditUser, s.auditIP = p.Username, p.AuditIP()
	m.audit.Security("SSH_SESSION_OPENED", kv...)
}

func (m *Manager) auditConnectFailed(p principal.Principal, t client.Target, guest guestPlan, err error) {
	if m.audit == nil {
		return
	}
	kv := append([]any{"user", p.Username, "user_id", p.UserID, "ip_address", p.AuditIP()}, targetKV(t)...)
	if guest.vmid != 0 {
		kv = append(kv, "guest", guest.vmid)
	}
	kv = append(kv, "error", string(fault.CodeOf(err)))
	m.audit.SecurityWarning("SSH_CONNECT_FAILED", kv...)
}

// auditClosed runs once per session: from terminateIf, or from open when
// the session could not be registered.
func (s *Session) auditClosed(reason string) {
	if s.m.audit == nil || s.auditUser == "" {
		return
	}
	info, _ := s.snapshot()
	kv := []any{"user", s.auditUser, "user_id", s.owner, "ip_address", s.auditIP,
		"session_id", s.id, "host", info.Host, "port", info.Port, "ssh_user", info.Username,
		"reason", reason, "duration_seconds", int64(s.m.now().Sub(s.created) / time.Second)}
	if info.Guest != 0 {
		kv = append(kv, "guest", info.Guest)
	}
	s.m.audit.Security("SSH_SESSION_CLOSED", kv...)
}
