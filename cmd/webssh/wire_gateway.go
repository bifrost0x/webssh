package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/hosts"
	"github.com/bifrost0x/webssh/internal/netpolicy"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/gateway"
	"github.com/bifrost0x/webssh/internal/ssh/tailscale"
	"github.com/bifrost0x/webssh/internal/terminal"
)

// gatewayArea wires the area "gateway": the SSH gateway and Tailscale SSH (internal/ssh/gateway, internal/ssh/tailscale).
func gatewayArea() extension {
	return extension{
		name: "gateway",
		prepare: func(sys *system) error {
			v := newVariantProvider(sys)
			sys.optional.terminalVariants = v
			sys.optional.hostVariants = v
			sys.optional.tailscaleAllowed = v.tailscaleAllowed
			reserveTailscaleNames(sys)
			return nil
		},
		wire: func(sys *system) error {
			v, ok := sys.optional.terminalVariants.(*variantProvider)
			if !ok {
				return nil
			}
			sys.realtime.Mount(v.registry.Routes()...)
			return nil
		},
		background: func(ctx context.Context, sys *system) {
			warnTailnetGap(sys)
			warnTailscaleNames(ctx, sys)
		},
	}
}

var (
	_ terminal.Variants = (*variantProvider)(nil)
	_ hosts.Variants    = (*variantProvider)(nil)
)

// variantProvider prepares gateway and Tailscale SSH connections for the
// terminal and checks the same fields of saved hosts.
type variantProvider struct {
	sys      *system
	registry *gateway.Registry
	policy   *tailscale.Policy
}

func newVariantProvider(sys *system) *variantProvider {
	v := &variantProvider{sys: sys}
	v.registry = &gateway.Registry{Enabled: v.gatewayOn}
	v.policy = tailscale.New(tailscaleConfig(sys.cfg.Network), func(ctx context.Context, host string) ([]netip.Addr, error) {
		return netpolicy.Lookup(ctx, net.DefaultResolver, host)
	}, nil)
	return v
}

func tailscaleConfig(n config.Network) tailscale.Config {
	c := tailscale.Config{Enabled: n.TailscaleSSHEnabled, Interface: n.TailscaleInterface,
		AllowedWebSSHUsers: n.Tailscale.AllowedWebSSHUsers, AllowedRemoteUsers: n.Tailscale.AllowedRemoteUsers}
	for _, t := range n.Tailscale.AllowedTargets {
		c.AllowedTargets = append(c.AllowedTargets, tailscale.Target{Host: t.Host, Port: t.Port})
	}
	return c
}

// gatewayOn reads the administrator switch ssh_gateway_enabled; a failure
// to read it counts as off (fail closed).
func (v *variantProvider) gatewayOn(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	app, err := v.sys.settings.App(ctx)
	if err != nil {
		v.sys.log.Warn("gateway setting unreadable; the gateway stays off", "err", err)
		return false
	}
	return app.SSHGatewayEnabled
}

var (
	errGatewayClient = fault.New(fault.InvalidRequest, "Gateway connections require an updated interactive client")
	errGatewayRoute  = fault.New(fault.InvalidRequest, "Unsupported gateway client or route")
)

// Prepare implements terminal.Variants.
func (v *variantProvider) Prepare(ctx context.Context, a terminal.VariantAttempt) (client.Target, context.Context, func(), error) {
	t := a.Target
	if a.Files && t.Display.Tailscale {
		// Quick SFTP never ran over Tailscale SSH.
		return client.Target{}, nil, nil, errGatewayRoute
	}
	if t.Display.Tailscale {
		auth, err := v.policy.Authorize(ctx, tsUser(a.User), t.Hop.Host, t.Hop.Port, t.Hop.User)
		v.auditTailscale(a.User, t, err)
		if err != nil {
			return client.Target{}, nil, nil, err
		}
		t.Hop.Host, t.Hop.User = auth.Host(), auth.RemoteUser()
		t.Variant = auth.Variant()
		return t, ctx, func() {}, nil
	}
	if !a.Interactive {
		return client.Target{}, nil, nil, errGatewayClient
	}
	if _, _, err := gateway.ParseSelector(t.Hop.User); err != nil {
		return client.Target{}, nil, nil, err
	}
	attempt, actx, end, err := v.registry.Begin(ctx, gateway.Owner{Peer: a.Peer.ID(), UserID: a.User.UserID}, a.RequestID, a.Peer, true)
	if err != nil {
		return client.Target{}, nil, nil, err
	}
	// A file connection has no temporary terminal to prepare, but the
	// gateway can still ask in-band while its SFTP channel opens.
	if a.Files {
		t.Variant = attempt.FileVariant()
	} else {
		t.Variant = attempt.Variant(true)
	}
	return t, actx, end, nil
}

// Interact implements terminal.Variants for an ordinary connection whose
// page answers prompts: an attempt without the gateway switch carries the
// keyboard-interactive rounds to the page (ssh_interaction).
func (v *variantProvider) Interact(ctx context.Context, a terminal.VariantAttempt) (client.Challenger, context.Context, func(), error) {
	attempt, actx, end, err := v.registry.Begin(ctx, gateway.Owner{Peer: a.Peer.ID(), UserID: a.User.UserID}, a.RequestID, a.Peer, false)
	if err != nil {
		return nil, nil, nil, err
	}
	return attempt.Challenger(), actx, end, nil
}

func tsUser(p principal.Principal) tailscale.User {
	return tailscale.User{ID: p.UserID, Username: p.Username, IsAdmin: p.IsAdmin}
}

// auditTailscale records every use of the shared node identity, as
// log_tailscale_ssh_usage did.
func (v *variantProvider) auditTailscale(p principal.Principal, t client.Target, err error) {
	if v.sys.audit == nil {
		return
	}
	var msg string
	if err != nil {
		_, _, msg = fault.Status(err)
	}
	v.sys.audit.TailscaleSSH(p.Username, t.Hop.Host, t.Hop.Port, t.Hop.User, p.AuditIP(), err == nil, msg)
}

// GatewayEnabled implements hosts.Variants.
func (v *variantProvider) GatewayEnabled(ctx context.Context) error {
	if !v.gatewayOn(ctx) {
		return gateway.ErrDisabled
	}
	return nil
}

// GatewaySelector implements hosts.Variants.
func (v *variantProvider) GatewaySelector(username string) error {
	_, _, err := gateway.ParseSelector(username)
	return err
}

// TailscaleAccess implements hosts.Variants for the principal of ctx.
func (v *variantProvider) TailscaleAccess(ctx context.Context, host string, port int, remoteUser string) error {
	p, ok := principal.From(ctx)
	if !ok {
		return tailscale.ErrNotEnabled
	}
	return v.policy.Check(tsUser(p), host, port, remoteUser)
}

// tailscaleAllowed is tailscale_ssh_allowed of the pages.
func (v *variantProvider) tailscaleAllowed(p principal.Principal) bool {
	return v.policy.UserMayUse(tsUser(p))
}

const tailscaleUsersVariable = "TAILSCALE_SSH_ALLOWED_WEBSSH_USERS"

// reserveTailscaleNames keeps the names of
// TAILSCALE_SSH_ALLOWED_WEBSSH_USERS, compared case-folded, from sources
// whose members the operator does not control: the list grants Tailscale
// SSH to whatever account carries the name, also a managed one, so a
// visitor must not claim a listed name that has no account yet.
// Self-registration refuses the names; GitHub sign-in creates them only
// while it is limited to organizations (grantedNames); LDAP creates them,
// since the operator runs the directory. OIDC creates no accounts. The
// list is reserved also while the feature is off, since turning it on
// needs only a restart.
func reserveTailscaleNames(sys *system) {
	names := sys.cfg.Network.Tailscale.AllowedWebSSHUsers
	if len(names) == 0 {
		return
	}
	sys.accounts.Granted = func(name string) (string, bool) {
		folded := accounts.FoldName(name)
		return tailscaleUsersVariable, slices.ContainsFunc(names, func(n string) bool { return accounts.FoldName(n) == folded })
	}
}

// grantedNames hands the reserved names to a sign-in source; it reads
// them when asked, so the order of wiring does not matter.
func grantedNames(sys *system) func(string) (string, bool) {
	return func(name string) (string, bool) {
		if sys.accounts.Granted == nil {
			return "", false
		}
		return sys.accounts.Granted(name)
	}
}

// warnTailscaleNames warns at the start about listed names that have no
// account: the account created under that name gets Tailscale SSH.
func warnTailscaleNames(ctx context.Context, sys *system) {
	if !sys.cfg.Network.TailscaleSSHEnabled {
		return
	}
	for _, name := range sys.cfg.Network.Tailscale.AllowedWebSSHUsers {
		_, err := sys.accounts.ByUsername(ctx, name)
		switch {
		case fault.Is(err, fault.NotFound):
			sys.log.Warn(tailscaleUsersVariable+" lists an account that does not exist; remove it, or create the account "+
				"on the administration page or through LDAP or GitHub sign-in limited to organizations",
				"user", name, "kind", string(config.WarnAccess), "variable", tailscaleUsersVariable)
		case err != nil:
			sys.log.Warn("Tailscale SSH accounts not checked", "err", err)
			return
		}
	}
}

// warnTailnetGap tells the administrator at every start that an upgraded
// installation still lets ordinary SSH reach tailnet nodes, as the Python release warned.
func warnTailnetGap(sys *system) {
	if sys.policy == nil || !sys.policy.TailnetLegacyGap() {
		return
	}
	const msg = "Tailscale SSH is disabled but the Tailscale interface exists; ordinary SSH to tailnet nodes is not blocked " +
		"(setting netpolicy.tailnet_follows_switch carried over from the previous release), see docs/tailscale-ssh.md"
	sys.log.Warn(msg, "interface", sys.cfg.Network.TailscaleInterface)
	if sys.audit != nil {
		sys.audit.Event(audit.Warning, "TAILNET_ROUTE_RESTRICTION_FOLLOWS_SWITCH",
			audit.F("message", msg), audit.F("interface", sys.cfg.Network.TailscaleInterface))
	}
}
