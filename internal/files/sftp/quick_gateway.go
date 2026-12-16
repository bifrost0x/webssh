package sftp

import (
	"context"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// The attempts of Quick SFTP. A page that answers prompts (interactive)
// asks with a request id: a gateway selector and the further rounds of
// keyboard-interactive (for example a one-time code) are put to that page
// under the id, and the attempt can be cancelled until it produced its
// source. A jump host in front of the gateway is used as in the terminal;
// Tailscale SSH and, for a gateway, SOCKS5 proxies are refused, as in the
// Python release.

var errGatewayRoute = fault.New(fault.InvalidRequest, "Unsupported gateway client or route")

type quickKey struct {
	peer      uint64
	requestID string
}

type quickAttempt struct {
	owner     int64
	cancel    context.CancelFunc
	committed bool
	cancelled bool
}

// quickPlan is how one attempt runs: the target, the context it must run
// in, the prompts it uses and end, which is called once it is over.
type quickPlan struct {
	target client.Target
	ctx    context.Context
	ix     client.Interaction
	end    func()
}

// planQuick registers the attempt, so its page can cancel it, and prepares
// the gateway form of a selector or the prompts of an ordinary target.
func (a *Area) planQuick(ctx context.Context, peer protocol.Peer, req protocol.FilesQuickOpen, interactive bool,
	t client.Target) (quickPlan, error) {
	variant := a.Connector.NeedsVariant(t)
	if variant && (t.Display.Tailscale || !interactive || req.ClientRequestID == "" || t.Proxy != nil) {
		return quickPlan{}, errGatewayRoute
	}
	ix := a.Connector.Interaction(peer, req.ClientRequestID)
	if req.ClientRequestID == "" {
		return quickPlan{target: t, ctx: ctx, ix: ix, end: func() {}}, nil
	}
	cctx, forget, err := a.beginQuick(ctx, peer, req.ClientRequestID)
	if err != nil {
		return quickPlan{}, err
	}
	end := func() {}
	switch {
	case variant:
		t, cctx, end, err = a.Connector.PrepareFiles(cctx, peer, req.ClientRequestID, t)
	case interactive:
		ix, cctx, end, err = a.Connector.InteractFiles(cctx, peer, req.ClientRequestID, t)
	}
	if err != nil {
		forget()
		return quickPlan{}, err
	}
	return quickPlan{target: t, ctx: cctx, ix: ix, end: func() { end(); forget() }}, nil
}

// beginQuick registers one attempt of peer under requestID and returns its
// context, which a cancel ends, and the function that forgets it.
func (a *Area) beginQuick(ctx context.Context, peer protocol.Peer, requestID string) (context.Context, func(), error) {
	k := quickKey{peer: peer.ID(), requestID: requestID}
	cctx, cancel := context.WithCancel(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.quick[k] != nil {
		cancel()
		return nil, nil, fault.New(fault.Conflict, "Connection request already in progress")
	}
	if a.quick == nil {
		a.quick = map[quickKey]*quickAttempt{}
	}
	att := &quickAttempt{owner: peer.Principal().UserID, cancel: cancel}
	a.quick[k] = att
	return cctx, func() {
		a.mu.Lock()
		if a.quick[k] == att {
			delete(a.quick, k)
		}
		a.mu.Unlock()
		cancel()
	}, nil
}

// commitQuick marks the attempt of peer as done, so a cancel
// that comes later is refused; it reports false when the attempt was
// cancelled first (commit_if_active).
func (a *Area) commitQuick(peer protocol.Peer, requestID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	att := a.quick[quickKey{peer: peer.ID(), requestID: requestID}]
	if att == nil {
		// An attempt without a request id cannot be cancelled.
		return true
	}
	if att.cancelled {
		return false
	}
	att.committed = true
	return true
}

// quickCancel is ssh_gateway_quick_cancel: not_found without a running
// attempt of the caller on this connection, conflict once the source
// exists.
func (a *Area) quickCancel(ctx context.Context, peer protocol.Peer, req protocol.FilesQuickCancel) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	att := a.quick[quickKey{peer: peer.ID(), requestID: req.ClientRequestID}]
	switch {
	case att == nil || att.owner != p.UserID || att.cancelled:
		return nil, fault.New(fault.NotFound, "")
	case att.committed:
		return nil, fault.New(fault.Conflict, "The connection was already established.")
	}
	att.cancelled = true
	att.cancel()
	return nil, nil
}
