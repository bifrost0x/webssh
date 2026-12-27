package terminal

import (
	"context"
	"errors"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// attemptKey names a connection attempt: the request_id is chosen by the
// client and unique only on its connection.
type attemptKey struct {
	peer      uint64
	requestID string
}

type attemptState int

const (
	attemptPending attemptState = iota
	attemptCancelled
	attemptCommitted
)

// attempt is a terminal.open in progress. state is guarded by Manager.mu.
type attempt struct {
	owner  int64
	gen    uint64 // revocation generation of owner at the start
	pass   uint64 // Manager.tailnetPass at the start
	cancel context.CancelFunc
	state  attemptState
}

func (m *Manager) addAttempt(k attemptKey, owner int64, cancel context.CancelFunc) (*attempt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return nil, fault.New(fault.Unavailable, "The server is shutting down.")
	}
	if m.attempts[k] != nil {
		return nil, fault.New(fault.Busy, "Connection request already in progress.")
	}
	a := &attempt{owner: owner, cancel: cancel, gen: m.revoked[owner], pass: m.tailnetPass}
	m.attempts[k] = a
	return a, nil
}

func (m *Manager) removeAttempt(k attemptKey, a *attempt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempts[k] == a {
		delete(m.attempts, k)
	}
}

// commit is the point of no return: whichever of commit and cancel comes
// first wins (Python: commit_if_active).
func (m *Manager) commit(a *attempt) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.state != attemptPending {
		return false
	}
	a.state = attemptCommitted
	return true
}

func (m *Manager) cancelled(a *attempt) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return a.state == attemptCancelled
}

// cancelAttemptsOf cancels every pending attempt that match selects.
func (m *Manager) cancelAttemptsOf(match func(attemptKey, *attempt) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, a := range m.attempts {
		if a.state == attemptPending && match(k, a) {
			a.state = attemptCancelled
			a.cancel()
		}
	}
}

var errCancelled = fault.New(fault.Cancelled, "")

// open is terminal.open. The channel is claimed first, so a client that
// reuses a channel learns it at once and output of the new session is
// addressable before the result. Prompts go to this connection only.
func (m *Manager) open(ctx context.Context, peer protocol.Peer, req protocol.TerminalOpen) (protocol.TerminalOpened, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	freeChannel, err := m.reserve(peer, req.Ch)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	defer freeChannel()
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	key := attemptKey{peer: peer.ID(), requestID: req.RequestID}
	att, err := m.addAttempt(key, p.UserID, cancel)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	defer m.removeAttempt(key, att)

	target, share, err := m.openTarget(actx, p, &req)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	guest, err := m.planGuest(actx, p.UserID, req.Target)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	target, vctx, endVariant, challenger, err := m.prepareVariant(actx, peer, p, req, target)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	defer endVariant()
	actx = vctx
	plan, err := m.planTmux(actx, p.UserID, req.Target, target)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	startup, err := m.resolveStartup(actx, p.UserID, req.Target.Startup)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	hp, err := m.planHerdr(actx, p.UserID, req.Target, target, startup)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	if guest.vmid != 0 {
		hp = herdrPlan{}
	}
	// The reservation does not end with the attempt; a cancelled attempt
	// gives it back below, as before the quota moved to the policy.
	release, err := m.quota.reserve(context.WithoutCancel(actx), p.UserID)
	if err != nil {
		return protocol.TerminalOpened{}, err
	}
	var ix client.Interaction = &interaction{m: m, peer: peer, owner: p.UserID, requestID: req.RequestID}
	if challenger != nil {
		ix = challengingInteraction{ix, challenger}
	}
	if share != nil {
		ix = sharedInteraction{ix}
	}
	o, err := m.openShell(actx, target, ix, req.Rows, req.Cols, plan, hp, guest)
	if err != nil {
		release()
		if m.cancelled(att) {
			return protocol.TerminalOpened{}, errCancelled
		}
		m.auditConnectFailed(p, target, guest, share, err)
		return protocol.TerminalOpened{}, share.explain(err)
	}
	sh, tm := o.shell, o.tmux
	reattached := plan.reattach || tm != nil && tm.reattach
	if !m.commit(att) || peer.Context().Err() != nil {
		release()
		m.spawn(func() { m.finish("", p.UserID, sh, tm, endDiscard) })
		return protocol.TerminalOpened{}, errCancelled
	}
	info := withTmux(sessionInfo(target), tm, plan)
	// The overview is granted to the session only if it still holds now.
	info.Herdr = hp.overview && m.herdr.Overview(context.WithoutCancel(actx), p.UserID, target.Display.ProfileID)
	info.UseHerdr = o.herdr
	info.Guest, info.GuestName = guest.vmid, guest.name
	info = share.describe(withKeyExchange(info, target, o.host))
	s := m.newSession(p.UserID, sh, info, release)
	s.opener, s.request, s.tmux, s.host, s.share = peer.ID(), req.RequestID, tm, o.host, share
	if tm != nil {
		m.recordTmux(s)
	}
	// The opener is recorded before the session is registered: from then
	// on any close (a revocation, an administrator, a shell that ends at
	// once) writes SSH_SESSION_CLOSED from these fields, and the
	// registration orders the write before those reads.
	m.auditOpened(p, target, s, info, reattached)
	err = m.registerOpened(actx, s, att)
	m.recorded(s.id)
	if err != nil {
		reason := reasonDiscarded
		if errors.Is(err, errTailnetRoute) {
			reason = reasonTailnet
		}
		s.auditClosed(reason)
		release()
		m.spawn(func() { m.finish(s.id, p.UserID, sh, tm, endDiscard) })
		return protocol.TerminalOpened{}, err
	}
	// Startup commands run after a connect, never on a tmux reattach. They
	// are queued before the writer starts, so they are the first input.
	var delivered <-chan error
	if startup != "" && !reattached {
		delivered = s.queueStartup(terminalInput(startup))
	}
	// Bind before the loops start: nothing is read yet, so the first
	// output goes live to the channel without a replay. A share that ended
	// while the attempt was under way is noticed here: RecheckShares did
	// not see the session yet.
	attachErr := m.checkShare(actx, s)
	if attachErr == nil {
		_, attachErr = m.attach(peer, s, req.Ch, 0, true)
	}
	s.start(nil)
	if attachErr != nil {
		s.terminateAs(reasonClosed, nil, endDiscard)
		return protocol.TerminalOpened{}, attachErr
	}
	if delivered != nil {
		if err := s.awaitStartup(delivered); err != nil {
			s.terminateAs(reasonClosed, nil, endDiscard)
			return protocol.TerminalOpened{}, err
		}
	}
	info, _ = s.snapshot()
	return protocol.TerminalOpened{SessionID: s.id, Info: m.withFileSource(p, info), TmuxRecreated: o.recreated}, nil
}

// cancelOpen is terminal.cancel: ok when the attempt was cancelled,
// not_found without such an attempt on this connection, conflict when it
// already produced its session.
func (m *Manager) cancelOpen(ctx context.Context, peer protocol.Peer, req protocol.TerminalCancel) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.attempts[attemptKey{peer: peer.ID(), requestID: req.RequestID}]
	switch {
	case a == nil || a.owner != p.UserID || a.state == attemptCancelled:
		return nil, fault.New(fault.NotFound, "")
	case a.state == attemptCommitted:
		return nil, fault.New(fault.Conflict, "The connection was already established.")
	}
	a.state = attemptCancelled
	a.cancel()
	return nil, nil
}
