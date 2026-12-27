package terminal

import (
	"context"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// openMaxPayload fits a typed password, every field of the target and
// the largest startup text, parameter override and display name, escaped
// as JSON.
const openMaxPayload = 8<<10 + 3*2*protocol.MaxStartupBytes

// Routes are the terminal and prompt message types for the realtime
// endpoint. Handlers that wait on the network are Async; the others run on
// the read loop and take only short locks.
func (m *Manager) Routes() []protocol.Route {
	return []protocol.Route{
		protocol.Handle(protocol.TypeTerminalOpen,
			protocol.Spec{Async: true, Mutates: true, RateKey: "ssh_connect", Timeout: m.cfg.OpenTimeout, MaxPayload: openMaxPayload},
			m.open),
		protocol.Handle(protocol.TypeTerminalCancel, protocol.Spec{}, m.cancelOpen),
		protocol.Handle(protocol.TypeTerminalDiscardLate, protocol.Spec{Mutates: true}, m.discardLate),
		protocol.Handle(protocol.TypeTerminalAttach, protocol.Spec{}, m.attachRequest),
		protocol.Handle(protocol.TypeTerminalDetach, protocol.Spec{}, m.detachRequest),
		protocol.Handle(protocol.TypeTerminalClose, protocol.Spec{Mutates: true}, m.closeRequest),
		protocol.Handle(protocol.TypeTerminalResumable, protocol.Spec{Async: true}, m.resumableRequest),
		protocol.Handle(protocol.TypeTerminalResize, protocol.Spec{}, m.resizeRequest),
		protocol.Handle(protocol.TypeTerminalRename, protocol.Spec{Mutates: true}, m.renameRequest),
		protocol.Handle(protocol.TypePromptAnswer, protocol.Spec{}, m.answerRequest),
	}
}

func (m *Manager) attachRequest(ctx context.Context, peer protocol.Peer, req protocol.TerminalAttach) (protocol.TerminalAttached, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.TerminalAttached{}, err
	}
	s, err := m.lookup(p.UserID, req.SessionID)
	if err != nil {
		return protocol.TerminalAttached{}, err
	}
	if err := m.checkTailscale(p, s); err != nil {
		return protocol.TerminalAttached{}, err
	}
	return m.attach(peer, s, req.Ch, req.AfterSeq, false)
}

// detachRequest unbinds a channel; an unknown channel is a no-op (also
// after terminal.resync_required).
func (m *Manager) detachRequest(ctx context.Context, peer protocol.Peer, req protocol.ChannelRef) (*protocol.Empty, error) {
	if _, err := principal.Require(ctx); err != nil {
		return nil, err
	}
	if a := m.attachmentOf(peer, req.Ch); a != nil && a.sess != nil {
		m.detach(a, "")
	}
	return nil, nil
}

// closeRequest ends a session; every connection it was attached to and the
// requester receive terminal.closed. With Forget, a session that is only
// offered for a reattach loses that offer.
func (m *Manager) closeRequest(ctx context.Context, peer protocol.Peer, req protocol.SessionRef) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	s, err := m.lookup(p.UserID, req.SessionID)
	if err != nil {
		// Only on request: a reconnect closes its old session as well, and
		// needs the row when that session has just dropped.
		if !req.Forget && !req.Detach {
			return nil, err
		}
		settle := m.forgetOffer
		if req.Detach {
			// Detached already; the page learns whether tmux ended with it.
			settle = m.offered
		}
		found, ferr := settle(ctx, p.UserID, req.SessionID)
		if ferr != nil {
			return nil, ferr
		}
		if !found {
			return nil, err
		}
		return nil, nil
	}
	end := endKill
	if req.Detach {
		end = endDetach
	}
	s.terminateAs(reasonUser, peer, end)
	return nil, nil
}

// resumableRequest tells a page that lost a session whether it is still
// live or can be reattached, without changing either.
func (m *Manager) resumableRequest(ctx context.Context, _ protocol.Peer, req protocol.SessionRef) (protocol.TerminalResumable, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.TerminalResumable{}, err
	}
	if _, err = m.lookup(p.UserID, req.SessionID); err == nil {
		return protocol.TerminalResumable{Live: true}, nil
	}
	m.awaitSettled(ctx, p.UserID, req.SessionID)
	found, ferr := m.offered(ctx, p.UserID, req.SessionID)
	if ferr != nil {
		return protocol.TerminalResumable{}, ferr
	}
	if !found {
		return protocol.TerminalResumable{}, err
	}
	return protocol.TerminalResumable{}, nil
}

// discardLate ends a session whose connection attempt the page had given
// up on.
func (m *Manager) discardLate(ctx context.Context, peer protocol.Peer, req protocol.SessionRef) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	s, err := m.lookup(p.UserID, req.SessionID)
	if err != nil {
		return nil, err
	}
	// Only the connection that started the attempt can discard it, and
	// only with the attempt's request id, as the Python release required.
	if s.opener != peer.ID() || req.RequestID == "" || s.request != req.RequestID {
		return nil, fault.New(fault.NotFound, "Session not found.")
	}
	s.terminateAs(reasonDiscarded, peer, endDiscard)
	return nil, nil
}

func (m *Manager) resizeRequest(ctx context.Context, peer protocol.Peer, req protocol.TerminalResize) (*protocol.Empty, error) {
	if _, err := principal.Require(ctx); err != nil {
		return nil, err
	}
	a := m.attachmentOf(peer, req.Ch)
	if a == nil || a.sess == nil {
		return nil, fault.New(fault.NotFound, "Session not found.")
	}
	a.sess.resize(req.Rows, req.Cols)
	return nil, nil
}

// renameRequest sets the display name; an empty name clears it. It lives
// with the session and is listed again after a reload; a persistent tmux
// session, live or detached, keeps it in its row.
func (m *Manager) renameRequest(ctx context.Context, _ protocol.Peer, req protocol.TerminalRename) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	name := displayName(req.Name)
	s, lookupErr := m.lookup(p.UserID, req.SessionID)
	if lookupErr == nil {
		s.rename(name)
		if s.tmux == nil || !s.tmux.recorded {
			return nil, nil
		}
	}
	if m.store.db == nil {
		return nil, lookupErr
	}
	found, err := m.store.rename(ctx, p.UserID, req.SessionID, name)
	switch {
	case err != nil:
		return nil, fault.Wrap(fault.StorageError, err, "")
	case !found && lookupErr != nil:
		return nil, lookupErr
	}
	return nil, nil
}

func (m *Manager) answerRequest(ctx context.Context, peer protocol.Peer, req protocol.PromptAnswer) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	return nil, m.prompts.resolve(peer.ID(), p.UserID, req.PromptID, req.Kind, req.Accepted)
}
