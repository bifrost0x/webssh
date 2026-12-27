package terminal

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// endMode says what happens to a session's tmux session when the terminal
// session ends. Sessions without tmux ignore it.
type endMode int

const (
	// endDetach leaves tmux running for a later reattach: idle timeout,
	// sign-out, server shutdown.
	endDetach endMode = iota
	// endProbe follows the end of the shell: the row stays only while
	// tmux still runs on the host (or that cannot be told).
	endProbe
	// endKill is the user closing the tab: tmux ends unless another live
	// session of the user is attached to it (a reconnect that replaced
	// this one).
	endKill
	// endDiscard abandons an attempt: a new tmux session ends, a
	// reattached one stays.
	endDiscard
	// endRevoke ends tmux after access was revoked and reports a kill
	// that was not confirmed.
	endRevoke
)

// tmuxGone are the tmux errors that mean the session no longer exists.
var tmuxGone = [][]byte{[]byte("can't find session"), []byte("no server running"), []byte("session not found")}

// saysTmuxGone reports whether stderr says that the session name is gone. A
// tmux without exact targets looks for one called "=name", and its answer
// says nothing about name.
func saysTmuxGone(stderr []byte, name string) bool {
	if bytes.Contains(stderr, []byte("="+name)) {
		return false
	}
	return slices.ContainsFunc(tmuxGone, func(marker []byte) bool { return bytes.Contains(stderr, marker) })
}

// tmuxLost reports whether the host says that a tmux session to reattach
// does not exist. Without a clear answer it is false. After a reboot tmux
// has no socket; that does not count as a confirmed end in killTmux, since
// a server whose socket was only deleted still runs.
func tmuxLost(ctx context.Context, h remoteHost, name string) bool {
	line, err := tmuxTargetCommand("has-session", name)
	if err != nil {
		return false
	}
	status, stderr, err := h.run(ctx, line, tmuxCmdTimeout)
	if err != nil || status == 0 {
		return false
	}
	noSocket := bytes.Contains(stderr, []byte("error connecting to ")) && bytes.Contains(stderr, []byte("(No such file or directory)"))
	return noSocket || saysTmuxGone(stderr, name)
}

// tmuxHas reports whether the host confirms that the tmux session runs.
func tmuxHas(ctx context.Context, h remoteHost, name string) bool {
	line, err := tmuxTargetCommand("has-session", name)
	if err != nil {
		return false
	}
	status, _, err := h.run(ctx, line, tmuxCmdTimeout)
	return err == nil && status == 0
}

// settling is a session that ended while its tmux row is not decided yet.
type settling struct {
	owner int64
	done  chan struct{}
}

// awaitSettled waits until the row of owner's ended session id is decided,
// at most resumableWait.
func (m *Manager) awaitSettled(ctx context.Context, owner int64, id string) {
	m.mu.Lock()
	s, ok := m.settling[id]
	m.mu.Unlock()
	if !ok || s.owner != owner {
		return
	}
	timer := time.NewTimer(resumableWait)
	defer timer.Stop()
	select {
	case <-s.done:
	case <-timer.C:
	case <-ctx.Done():
	}
}

// beginSettling runs before the session leaves the live ones, so a request
// finds it in one of the two places.
func (m *Manager) beginSettling(s *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settling[s.id] = settling{s.owner, make(chan struct{})}
}

func (m *Manager) settled(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.settling[id]; ok {
		delete(m.settling, id)
		close(s.done)
	}
}

// finish runs in the background after a session ended: it settles tmux,
// then closes the shell and its connection.
func (m *Manager) finish(id string, owner int64, sh client.Shell, tm *tmuxBinding, end endMode) {
	if tm != nil {
		m.endTmux(id, owner, tm, end)
		m.settled(id)
	}
	if err := sh.Close(); err != nil {
		m.log.Debug("terminal shell close", "session", id, "err", err)
	}
}

func (m *Manager) endTmux(id string, owner int64, tm *tmuxBinding, end endMode) {
	ctx, cancel := context.WithTimeout(context.Background(), tmuxEndTimeout)
	defer cancel()
	keep := true
	switch end {
	case endDetach:
		// One row is enough: a reconnect detaches the session it replaces.
		keep = !m.tmuxShared(id, owner, tm.name, true)
	case endProbe:
		line, err := tmuxTargetCommand("has-session", tm.name)
		if err == nil {
			var status int
			status, _, err = tm.host.run(ctx, line, tmuxCmdTimeout)
			keep = err != nil || status == 0
		}
	case endKill, endRevoke:
		keep = false
		if m.tmuxShared(id, owner, tm.name, false) {
			break
		}
		if !m.killTmux(ctx, tm) && end == endRevoke {
			// The transport was gone or the kill did not finish, so the
			// tmux session may still run (Python: TMUX_SESSION_NOT_ENDED).
			m.tmuxNotEnded("user_id", owner, "reason", "kill_unconfirmed", "tmux_session", tm.name)
		}
	case endDiscard:
		if !tm.reattach {
			keep = false
			m.killTmux(ctx, tm)
		}
	}
	if !tm.recorded {
		return
	}
	var err error
	if keep {
		err = m.store.detached(ctx, id, m.now())
	} else {
		err = m.store.remove(ctx, id)
	}
	if err != nil {
		m.log.Error("persistent tmux session not updated", "session", id, "err", err)
	}
}

// killTmux ends the tmux session; true when it is confirmed gone.
func (m *Manager) killTmux(ctx context.Context, tm *tmuxBinding) bool {
	line, err := tmuxTargetCommand("kill-session", tm.name)
	if err != nil {
		return false
	}
	status, stderr, err := tm.host.run(ctx, line, tmuxCmdTimeout)
	if err != nil {
		m.log.Debug("tmux kill-session failed", "tmux_session", tm.name, "err", err)
		return false
	}
	return status == 0 || saysTmuxGone(stderr, tm.name)
}

// tmuxShared reports whether another live session of owner runs the same
// tmux session, with recorded only one that has a row of its own.
func (m *Manager) tmuxShared(id string, owner int64, name string, recorded bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.id != id && s.owner == owner && s.tmux != nil && s.tmux.name == name && (s.tmux.recorded || !recorded) {
			return true
		}
	}
	return false
}

// recordTmux stores the row of a new tmux session before the session
// becomes visible. A failed write leaves the session running without a
// reconnect offer, as the Python release did; it is logged. Until recorded
// is called, the session counts as live, so a second reattach of the same
// tmux session cannot take its row for a leftover.
func (m *Manager) recordTmux(s *Session) {
	m.mu.Lock()
	m.recording[s.id] = s.owner
	m.mu.Unlock()
	info, tm := s.info, s.tmux
	now := m.now()
	row := PersistentRow{
		SessionID: s.id, UserID: s.owner, Host: info.Host, Port: int64(info.Port), Username: info.Username,
		KeyID: nullable(info.KeyID), AuthType: info.AuthType, TmuxSessionName: tm.name,
		DisplayName: nullable(info.DisplayName), JumpHostID: nullable(info.JumpHostID),
		SOCKSProxyID: nullable(info.SOCKSProxyID), ViaSOCKS: info.ViaSOCKS, ProfileID: nullable(info.ProfileID),
		ViaJump: nullable(info.ViaJump), ReconnectRouteKnown: info.ReconnectRouteKnown, Connected: true,
		CreatedAt: pyTime(now), LastActivity: pyTime(now),
	}
	ctx, cancel := context.WithTimeout(context.Background(), tmuxEndTimeout)
	defer cancel()
	if err := m.store.record(ctx, row, tm.reattach, func() []string { return m.liveIDs(s.owner) }); err != nil {
		m.log.Error("persistent tmux session not recorded", "session", s.id, "err", err)
		return
	}
	tm.recorded = true
}

// recorded ends what recordTmux began, once the session is registered or
// its attempt has failed.
func (m *Manager) recorded(id string) {
	m.mu.Lock()
	delete(m.recording, id)
	m.mu.Unlock()
}

// liveIDs are the ids of owner's sessions that are live or about to be.
func (m *Manager) liveIDs(owner int64) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for id, s := range m.sessions {
		if s.owner == owner {
			ids = append(ids, id)
		}
	}
	for id, user := range m.recording {
		if user == owner {
			ids = append(ids, id)
		}
	}
	return ids
}

// forgetOffer drops the reconnect offer sessionID of owner, false when
// there is none. WebSSH has no connection to end tmux through, so a tmux
// session that still runs is reported.
func (m *Manager) forgetOffer(ctx context.Context, owner int64, sessionID string) (bool, error) {
	if m.store.db == nil {
		return false, nil
	}
	r, found, err := m.store.forget(ctx, owner, sessionID, func() []string { return m.liveIDs(owner) })
	if err != nil {
		return false, fault.Wrap(fault.StorageError, err, "")
	}
	if found {
		m.tmuxNotEnded("user_id", owner, "reason", "forgotten", "host", r.Host, "port", r.Port, "ssh_user", r.Username,
			"tmux_session", r.TmuxSessionName)
	}
	return found, nil
}

// offered reports whether owner's tmux session sessionID, which has no live
// terminal, can still be reattached. Never while tmux is switched off.
func (m *Manager) offered(ctx context.Context, owner int64, sessionID string) (bool, error) {
	on, err := m.tmuxState(ctx)
	if err != nil {
		return false, fault.Wrap(fault.StorageError, err, "")
	}
	if !on {
		return false, nil
	}
	found, err := m.store.has(ctx, owner, sessionID)
	if err != nil {
		return false, fault.Wrap(fault.StorageError, err, "")
	}
	return found, nil
}

// withTmux adds the tmux fields to a new session's description.
func withTmux(info protocol.SessionInfo, tm *tmuxBinding, plan tmuxPlan) protocol.SessionInfo {
	if tm == nil {
		return info
	}
	info.UseTmux, info.TmuxSessionName, info.DisplayName = true, tm.name, displayName(plan.displayName)
	return info
}

// Persistent lists the persistent tmux sessions of p that no live session
// runs, oldest first: the reconnect offer of the page
// (persistent_session_available). Empty while tmux is switched off.
func (m *Manager) Persistent(ctx context.Context, p principal.Principal) ([]protocol.SessionInfo, error) {
	if !m.tmuxOn(ctx) {
		return nil, nil
	}
	rows, err := m.store.ofUser(ctx, p.UserID)
	if err != nil {
		return nil, fault.Wrap(fault.StorageError, err, "")
	}
	live := m.liveIDs(p.UserID)
	out := make([]protocol.SessionInfo, 0, len(rows))
	for _, r := range rows {
		if slices.Contains(live, r.SessionID) {
			continue
		}
		out = append(out, protocol.SessionInfo{
			SessionID: r.SessionID, Host: r.Host, Port: int(r.Port), Username: r.Username,
			AuthType: r.AuthType, KeyID: r.KeyID.String, ProfileID: r.ProfileID.String,
			ViaJump: r.ViaJump.String, JumpHostID: r.JumpHostID.String, SOCKSProxyID: r.SOCKSProxyID.String,
			ViaSOCKS: r.ViaSOCKS, ReconnectRouteKnown: r.ReconnectRouteKnown, UseTmux: true,
			TmuxSessionName: r.TmuxSessionName, DisplayName: r.DisplayName.String,
		})
	}
	return out, nil
}

// maxUsageLabels is the number of sessions named in a refusal (Python: 20).
const maxUsageLabels = 20

// UsingSOCKSProxy counts the persistent sessions of owner that need the
// SOCKS5 proxy for a reattach (hosts.PersistentSessions). The labels are
// display names or user@host of the first 20.
func (m *Manager) UsingSOCKSProxy(ctx context.Context, owner int64, proxyID string) (int, []string, error) {
	if m.store.db == nil {
		return 0, nil, nil
	}
	rows, err := m.store.ofUser(ctx, owner)
	if err != nil {
		return 0, nil, err
	}
	count, labels := 0, []string{}
	for _, r := range rows {
		if !r.SOCKSProxyID.Valid || r.SOCKSProxyID.String != proxyID {
			continue
		}
		count++
		if len(labels) < maxUsageLabels {
			label := r.DisplayName.String
			if label == "" {
				label = r.Username + "@" + r.Host
			}
			labels = append(labels, label)
		}
	}
	return count, labels, nil
}

// forgetUser removes every persistent session of owner after access was
// revoked and reports those no live connection could end.
func (m *Manager) forgetUser(owner int64, live []string) {
	if m.store.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), tmuxEndTimeout)
	defer cancel()
	rows, err := m.store.removeUser(ctx, owner)
	if err != nil {
		m.log.Error("persistent tmux sessions not removed", "user_id", owner, "err", err)
		return
	}
	for _, r := range rows {
		if !slices.Contains(live, r.SessionID) {
			m.tmuxNotEnded("user_id", owner, "reason", "detached", "host", r.Host, "port", r.Port, "ssh_user", r.Username,
				"tmux_session", r.TmuxSessionName)
		}
	}
}

// tmuxNotEnded reports a tmux session whose end was asked for but not
// confirmed (Python: TMUX_SESSION_NOT_ENDED), in the log and, when wired,
// in the security audit log.
func (m *Manager) tmuxNotEnded(kv ...any) {
	m.log.Warn("tmux session not ended", append([]any{"event", "TMUX_SESSION_NOT_ENDED"}, kv...)...)
	if m.audit != nil {
		m.audit.SecurityWarning("TMUX_SESSION_NOT_ENDED", kv...)
	}
}
