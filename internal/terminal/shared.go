package terminal

import (
	"context"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// sharePrefix marks the profile_id of a host another account shares:
// "share:<share id>".
const sharePrefix = "share:"

// The reasons the user sees when a share ends while a session runs on it.
// The page translates them (CLOSE_REASONS in session-manager.js).
const (
	reasonShareEnded   = "This host is no longer shared with you"
	reasonShareExpired = "The share of this host has expired"
)

// errShareUntrusted replaces the refused host key of a shared host: its
// recipient cannot trust a key for the owner.
var errShareUntrusted = fault.Refused(fault.HostKeyNotAccepted, "host_share_untrusted",
	"The owner has not accepted the key of this host yet. They have to connect to it once.")

// errShareKeyChanged replaces a changed or revoked host key of a shared
// host: only its owner can compare the keys and change what is trusted.
var errShareKeyChanged = fault.Refused(fault.HostKeyChanged, "host_share_key_changed",
	"The host presented a different key than the one its owner trusts. WebSSH blocked the connection. Tell the owner, who has to check the key.")

// SharedHosts opens the hosts other accounts share with the caller
// (internal/sharing through cmd/webssh). Every method checks the share
// anew; what does not hold is refused.
type SharedHosts interface {
	// Open resolves the host for its owner: Target.Owner is the owner,
	// whose keys and host keys the dialer uses, and Display names the
	// resources of the owner that Password takes. Passwords are not set.
	Open(ctx context.Context, p principal.Principal, shareID string) (t client.Target, ownerName string, err error)
	// Password is the owner's saved password for a resource of the target.
	Password(ctx context.Context, p principal.Principal, shareID, resourceID string) (string, error)
	// Holds reports whether a session of userID may go on: ended is nil
	// while it may, else the refusal; with an err that is not known.
	Holds(ctx context.Context, userID int64, shareID string) (ended, err error)
}

// sharedOpen is the share a session was opened with; nil for the user's
// own connection.
type sharedOpen struct{ id, ownerName string }

// openTarget resolves the target of terminal.open. For a shared host it
// strips everything the page asked for but the share itself: the owner's
// saved sign-in is used, and nothing runs besides the login shell.
func (m *Manager) openTarget(ctx context.Context, p principal.Principal, req *protocol.TerminalOpen) (client.Target, *sharedOpen, error) {
	id, ok := strings.CutPrefix(req.Target.ProfileID, sharePrefix)
	if !ok {
		t, err := m.resolve(ctx, p.UserID, req.Target)
		if err == nil {
			err = checkContainerHost(req.Target, t)
		}
		return t, nil, err
	}
	if m.shared == nil || req.Target.Guest != 0 || req.Target.Container != "" {
		return client.Target{}, nil, fault.New(fault.NotAvailable, "")
	}
	req.Target = protocol.OpenTarget{ProfileID: req.Target.ProfileID}
	t, ownerName, err := m.shared.Open(ctx, p, id)
	if err != nil {
		return client.Target{}, nil, err
	}
	if needsVariant(t) {
		return client.Target{}, nil, fault.New(fault.NotAvailable, "")
	}
	saved := func(ctx context.Context, resourceID string) (string, error) {
		return m.shared.Password(ctx, p, id, resourceID)
	}
	if t.Hop.Auth.KeyID == "" {
		host := t.Display.ProfileID
		if t.Hop.Auth, err = m.savedAuth(ctx, func(ctx context.Context) (string, error) { return saved(ctx, host) }); err != nil {
			return client.Target{}, nil, err
		}
	}
	if err := m.addRouteSecrets(ctx, saved, &t, protocol.OpenTarget{JumpSavedPassword: true, SOCKSSavedPassword: true}); err != nil {
		return client.Target{}, nil, err
	}
	// Without the ids of the owner's records nothing downstream takes the
	// session for one of the owner's or the user's own hosts.
	t.Display = client.Display{}
	return t, &sharedOpen{id: id, ownerName: ownerName}, nil
}

// describe leaves out of info what belongs to the owner.
func (o *sharedOpen) describe(info protocol.SessionInfo) protocol.SessionInfo {
	if o != nil {
		info.ProfileID, info.KeyID, info.ViaJump = sharePrefix+o.id, "", ""
	}
	return info
}

// explain replaces a refused host key by what the recipient can do about
// it; the keys the owner trusts are left out.
func (o *sharedOpen) explain(err error) error {
	switch {
	case o == nil:
		return err
	case fault.Is(err, fault.HostKeyNotAccepted):
		return errShareUntrusted
	case fault.Is(err, fault.HostKeyChanged), fault.Is(err, fault.HostKeyRevoked):
		return errShareKeyChanged
	}
	return err
}

// auditKV names the share in the audit log.
func (o *sharedOpen) auditKV() []any {
	if o == nil {
		return nil
	}
	return []any{"shared_by", o.ownerName, "share_id", o.id}
}

// sharedInteraction refuses every host key the owner does not trust yet:
// accepting it would store it for the owner.
type sharedInteraction struct{ client.Interaction }

func (sharedInteraction) HostKey(context.Context, client.HostKeyPrompt) (bool, error) {
	return false, nil
}

// checkShare refuses a new session whose share ended meanwhile. A share
// that cannot be checked is refused too.
func (m *Manager) checkShare(ctx context.Context, s *Session) error {
	if s.share == nil {
		return nil
	}
	ended, err := m.shared.Holds(context.WithoutCancel(ctx), s.owner, s.share.id)
	if err != nil {
		return err
	}
	return ended
}

// RecheckShares ends the sessions whose share no longer holds. One that
// cannot be checked stays for the next call. It returns the number of
// sessions it ended.
func (m *Manager) RecheckShares(ctx context.Context) int {
	m.mu.Lock()
	var open []*Session
	for _, s := range m.sessions {
		if s.share != nil {
			open = append(open, s)
		}
	}
	m.mu.Unlock()
	closed := 0
	for _, s := range open {
		ended, err := m.shared.Holds(ctx, s.owner, s.share.id)
		if err != nil {
			m.log.Warn("shared host not checked", "session", s.id, "err", err)
			continue
		}
		if ended == nil {
			continue
		}
		reason := reasonShareEnded
		if fault.ReasonOf(ended) == "host_share_expired" {
			reason = reasonShareExpired
		}
		if s.terminate(reason, nil) {
			closed++
		}
	}
	return closed
}
