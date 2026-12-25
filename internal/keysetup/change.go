package keysetup

import (
	"context"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// change is one run: what it was asked for and what it has done so far.
type change struct {
	*Service
	p    principal.Principal
	peer protocol.Peer
	req  protocol.KeySetupRun

	target  client.Target
	conn    *client.Conn // signed in with the password; nil with Installed
	key     Key
	created bool // key was made by this run
	added   bool // the line of key was added to the host by this run
	left    bool // it could not be removed again
}

func (c *change) do(ctx context.Context) (protocol.KeySetupDone, error) {
	host, err := c.Hosts.Host(ctx, c.p.UserID, c.req.ProfileID)
	if err != nil {
		return protocol.KeySetupDone{}, err
	}
	if !host.Password {
		return protocol.KeySetupDone{}, errNotPassword
	}
	switch {
	case c.req.KeyID != "":
		if c.key, err = c.Keys.Get(ctx, c.req.KeyID); err != nil {
			return protocol.KeySetupDone{}, err
		}
	case c.req.StepUp == "":
		// Asked for before anything happens, not after the connection.
		return protocol.KeySetupDone{}, fault.New(fault.StepUpRequired, "")
	}
	c.target, err = c.Connector.Target(ctx, c.p.UserID, protocol.OpenTarget{ProfileID: c.req.ProfileID,
		Password: c.req.Password, SavedPassword: c.req.SavedPassword,
		JumpPassword: c.req.JumpPassword, JumpSavedPassword: c.req.JumpSavedPassword,
		SOCKSPassword: c.req.SOCKSPassword, SOCKSSavedPassword: c.req.SOCKSSavedPassword})
	if err != nil {
		return protocol.KeySetupDone{}, err
	}
	if c.Connector.NeedsVariant(c.target) {
		return protocol.KeySetupDone{}, errVariant
	}
	ask, ctx, end, err := c.Connector.Interact(ctx, c.peer, c.req.RequestID, c.target)
	if err != nil {
		return protocol.KeySetupDone{}, err
	}
	defer end()

	openHome := false
	if !c.req.Installed {
		installed, home, err := c.install(ctx, ask, host)
		if err != nil {
			return protocol.KeySetupDone{}, err
		}
		if !installed {
			// The key stays in the store: the user adds it by hand.
			return c.result(protocol.KeySetupManual, ""), nil
		}
		openHome = home
	}

	c.step(stepVerify)
	if err := c.verify(ctx, ask); err != nil {
		if fault.Is(err, fault.AuthFailed) && openHome {
			return protocol.KeySetupDone{}, errOpenHome
		}
		if fault.Is(err, fault.AuthFailed) {
			return protocol.KeySetupDone{}, errRejected
		}
		return protocol.KeySetupDone{}, err
	}
	c.step(stepSave)
	unused, err := c.Hosts.UseKey(ctx, c.p.UserID, c.req.ProfileID, host, c.key.ID)
	if err != nil {
		return protocol.KeySetupDone{}, err
	}
	c.closeConn()
	return c.result(protocol.KeySetupSwitched, unused), nil
}

// install signs in with the password, creates the key unless one was
// chosen, and adds it to the account. It reports whether the host has the
// key now, and whether others may write to the home directory.
func (c *change) install(ctx context.Context, ask client.Interaction, host Host) (installed, openHome bool, err error) {
	c.step(stepConnect)
	if c.conn, err = c.Dialer.Dial(ctx, c.target, ask); err != nil {
		return false, false, err
	}
	c.step(stepKey)
	if c.key.ID == "" {
		if c.key, err = c.Keys.Create(ctx, host.Name, c.target.Hop.Legacy, c.req.StepUp); err != nil {
			return false, false, err
		}
		c.created = true
	}
	c.step(stepInstall)
	state, openHome, err := install(ctx, c.conn, c.key)
	c.added = state == lineAdded
	if err != nil {
		return false, false, err
	}
	if state == lineMissing {
		c.closeConn()
	}
	return state != lineMissing, openHome, nil
}

// verify signs in with nothing but the key, over the same route. Where
// WebSSH wrote the key itself, a command has to run as well: a key that is
// limited to one command cannot open a terminal.
func (c *change) verify(ctx context.Context, ask client.Interaction) error {
	t := c.target
	t.Hop.Auth = client.Auth{KeyID: c.key.ID}
	conn, err := c.Dialer.Dial(ctx, t, keyOnly{ask: ask, accepted: c.conn != nil})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if c.conn == nil {
		return nil
	}
	return answers(ctx, conn)
}

// undo takes back what a failed run did, also when its request is gone.
func (c *change) undo(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), undoTimeout)
	defer cancel()
	if c.added {
		if err := remove(ctx, c.conn, c.key); err != nil {
			c.left = true
			c.Log.Warn("key setup: public key not removed from the host", "err", err)
		}
	}
	c.closeConn()
	if c.created {
		if err := c.Keys.Discard(ctx, c.key.ID); err != nil {
			c.Log.Error("key setup: unused key not deleted", "key_id", c.key.ID, "err", err)
		}
	}
}

// withLeftover tells the page that the added line could not be removed.
func (c *change) withLeftover(err error) error {
	fe, ok := fault.From(err)
	if !ok || !c.left {
		return err
	}
	out := *fe
	out.Details = map[string]any{"key_left_on_host": true}
	return &out
}

func (c *change) closeConn() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func (c *change) step(name string) {
	_ = c.peer.SendEvent(protocol.TypeKeySetupStep, protocol.KeySetupStep{RequestID: c.req.RequestID, Step: name})
}

func (c *change) result(outcome, unused string) protocol.KeySetupDone {
	return protocol.KeySetupDone{Outcome: outcome, KeyID: c.key.ID, KeyName: c.key.Name, AuthorizedKey: line(c.key), UnusedCredentialID: unused}
}

func (c *change) audit(out protocol.KeySetupDone, err error) {
	// Without a grant this is the first half of the step-up exchange.
	if fault.Is(err, fault.StepUpRequired) {
		return
	}
	kv := []any{"user", c.p.Username, "user_id", c.p.UserID, "ip_address", c.p.AuditIP(), "profile_id", c.req.ProfileID,
		"host", c.target.Hop.Host, "port", c.target.Hop.Port, "ssh_user", c.target.Hop.User, "key_id", c.key.ID}
	if err != nil {
		c.Audit.SecurityWarning("SSH_KEY_SETUP_FAILED", append(kv, "error", string(fault.CodeOf(err)), "key_left_on_host", c.left)...)
		return
	}
	c.Audit.Security("SSH_KEY_SETUP", append(kv, "result", out.Outcome)...)
}

// keyOnly is the interaction of the check with the key. The target gets no
// answer to a password question, so nothing but the key can pass; a jump
// host may still ask for its second factor.
type keyOnly struct {
	ask client.Interaction
	// accepted: the user has just accepted host keys and banners of this
	// route.
	accepted bool
}

var _ client.Challenger = keyOnly{}

func (k keyOnly) HostKey(ctx context.Context, q client.HostKeyPrompt) (bool, error) {
	return k.ask.HostKey(ctx, q)
}

func (k keyOnly) Banner(ctx context.Context, q client.BannerPrompt) (bool, error) {
	if k.accepted {
		return true, nil
	}
	return k.ask.Banner(ctx, q)
}

func (k keyOnly) Challenge(ctx context.Context, q client.Challenge) ([]string, error) {
	if ch, ok := k.ask.(client.Challenger); ok && q.Role == client.RoleJump {
		return ch.Challenge(ctx, q)
	}
	return nil, fault.New(fault.AuthFailed, "")
}
