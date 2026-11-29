package terminal

import "time"

// reasonDetached ends a session no browser was attached to for
// DetachedTimeout. No browser is attached at that moment, so the page
// never shows it; the server log and the audit log name it.
const reasonDetached = "Detached terminal time limit reached"

// checkDetached ends every session that has had no attachment for
// DetachedTimeout, whatever its output, and frees its quota slot. A tmux
// session behind it stays on the host for a later reattach; a plain shell
// ends. A zero DetachedTimeout turns the limit off.
func (m *Manager) checkDetached(now time.Time) {
	limit := m.cfg.DetachedTimeout
	if limit <= 0 {
		return
	}
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.Unlock()
	for _, s := range list {
		var since time.Time
		// The check runs under the session lock, so an attach that comes
		// first keeps the session and one that comes later finds it gone.
		expired := func() bool {
			since = s.detachedAt
			return len(s.attached) == 0 && now.Sub(since) >= limit
		}
		if s.terminateIf(expired, reasonDetached, nil, endDetach) {
			m.detachedEnded(s, now.Sub(since))
		}
	}
}

// detachedEnded records the end of a detached session in the server log
// and, when wired, in the audit log.
func (m *Manager) detachedEnded(s *Session, detached time.Duration) {
	info, _ := s.snapshot()
	kv := []any{"user_id", s.owner, "reason", "detached_timeout", "host", info.Host, "port", info.Port,
		"ssh_user", info.Username, "detached_seconds", int64(detached / time.Second)}
	if s.tmux != nil {
		// The tmux session keeps running on the host.
		kv = append(kv, "tmux_session", s.tmux.name)
	}
	m.log.Info("detached terminal session ended", append([]any{"event", "SSH_SESSION_DETACHED_TIMEOUT"}, kv...)...)
	if m.audit != nil {
		m.audit.Security("SSH_SESSION_DETACHED_TIMEOUT", kv...)
	}
}
