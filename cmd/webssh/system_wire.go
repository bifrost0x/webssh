package main

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/auth/stepup"
	"github.com/bifrost0x/webssh/internal/auth/totp"
	"github.com/bifrost0x/webssh/internal/hostops"
	"github.com/bifrost0x/webssh/internal/hosts"
	"github.com/bifrost0x/webssh/internal/httpapi"
	"github.com/bifrost0x/webssh/internal/netpolicy"
	"github.com/bifrost0x/webssh/internal/operations"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/session"
	"github.com/bifrost0x/webssh/internal/settings"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/gateway"
	"github.com/bifrost0x/webssh/internal/ssh/hostkey"
	"github.com/bifrost0x/webssh/internal/terminal"
	"github.com/bifrost0x/webssh/internal/vault"
)

// The step-up service is the one provider of every consumer's StepUp
// interface; capabilities do not import each other, so the composition
// root checks the fit at compile time.
var (
	_ vault.StepUp      = (*stepup.Service)(nil)
	_ hostkey.StepUp    = (*stepup.Service)(nil)
	_ operations.StepUp = (*stepup.Service)(nil)
	_ accounts.StepUp   = (*stepup.Service)(nil)
	_ auth.StepUp       = (*stepup.Service)(nil)
	_ totp.StepUp       = (*stepup.Service)(nil)

	_ terminal.Profiles        = (*hosts.Service)(nil)
	_ terminal.SavedRoutes     = (*hosts.Service)(nil)
	_ terminal.Connections     = legacyAlgorithmShells{}
	_ terminal.Auditor         = (*audit.Logger)(nil)
	_ hosts.PersistentSessions = (*terminal.Manager)(nil)
	_ hosts.Keys               = (*vault.Service)(nil)
	_ client.KeySource         = (*vault.Service)(nil)
	_ client.HostKeys          = (*hostkey.Store)(nil)
	_ client.Network           = (*netpolicy.Policy)(nil)
	_ auth.Auditor             = (*audit.Logger)(nil)
)

// buildCapabilities wires the factors, step-up, sign-in flow, saved hosts,
// keys, host keys, network policy and terminal.
func (s *system) buildCapabilities(in bootInput) error {
	cfg := s.cfg
	opt := &s.optional
	gates := &operations.Gates{DB: s.db, Deployment: featureDeployment(cfg, in.lookup), Ready: maps.Clone(opt.featureReady), Audit: s.audit}
	s.gates = gates
	authAudit := authAudit{s.audit}
	s.recovery = &auth.Recovery{DB: s.db}
	s.throttle = &auth.Throttle{DB: s.db}
	s.mfa = &auth.MFA{DB: s.db, Accounts: mfaAccounts{s.accounts}, Gates: gates, Passkeys: opt.passkeyCount,
		Sessions: s.sessions, Audit: authAudit, Logger: s.log}
	s.totp = &totp.Service{DB: s.db, Ring: s.ring, MFA: s.mfa, Recovery: s.recovery, Throttle: s.throttle, Logger: s.log}
	s.mfa.TOTP = s.totp
	targets := map[principal.Action]stepup.TargetCheck{principal.ActionTOTPDelete: s.totp.OwnsTarget}
	if opt.passkeyTarget != nil {
		targets[principal.ActionPasskeyDelete] = opt.passkeyTarget
	}
	s.stepup = &stepup.Service{DB: s.db, Ring: s.ring, Sessions: sessionAssurance{s.sessions}, Accounts: mfaAccounts{s.accounts},
		Gates: gates, Passwords: passwordCheck{s.local, s.accounts}, TOTP: s.totp, Passkeys: opt.passkeys,
		LDAP: opt.ldapStepUp, Standing: opt.standing, Targets: targets, RecentWindow: cfg.StepUpMaxAge, Audit: authAudit, Logger: s.log}

	factors := []auth.Factor{totp.Factor{Service: s.totp}, recoveryFactor{s.db}}
	if opt.passkeyFactor != nil {
		factors = append(factors, opt.passkeyFactor)
	}
	s.limiter = auth.NewLimiter()
	s.flow = &auth.Flow{DB: s.db, MAC: s.ring, Accounts: s.accounts, Sessions: s.sessions, Binding: httpapi.BrowserBinding,
		Password: s.local, Passwords: s.local, Factors: factors, Gates: gates, Settings: signInSettings{s.settings},
		Limiter: s.limiter, Standing: opt.standing, Audit: s.audit, Root: cfg.ApplicationRoot,
		Limits: auth.Limits{Enabled: cfg.RateLimits.Enabled, Login: auth.ParseRule(cfg.RateLimits.Login, ruleLogin),
			Default: auth.ParseRule(cfg.RateLimits.Default, ruleDefault)},
		Bootstrap: cfg.Accounts.BootstrapRegistrationEnabled, FirstAccountHost: httpapi.FirstAccountHost(cfg.Origins.AllowedHosts),
		ClientAddr: httpapi.ClientAddr, Logger: s.log}

	var err error
	s.vault, err = vault.New(vault.Options{DB: s.db, Sealer: s.ring, StepUp: s.stepup, Audit: s.audit,
		Limits: vault.Limits{MaxRecords: cfg.Stores.SSHKeyMaxRecords, MaxStoreBytes: int64(cfg.Stores.SSHKeyStoreMaxBytes)}})
	if err != nil {
		return fmt.Errorf("key vault: %w", err)
	}
	s.hosts = &hosts.Service{DB: s.db, Keys: s.vault, Persistent: opt.persistent, Variants: opt.hostVariants, Limits: hostLimits(cfg),
		Commands: opt.hostCommands}
	s.notes = &hostops.Notes{DB: s.db}
	s.hostkeys = hostkey.New(s.db, s.log)
	if s.policy, err = s.networkPolicy(); err != nil {
		return fmt.Errorf("network policy: %w", err)
	}
	var network client.Network = s.policy
	if in.network != nil {
		network = in.network(s.policy)
	}
	keyExchanges := &hosts.KeyExchangeRecorder{Hosts: s.hosts, Log: s.log}
	s.closers = append(s.closers, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return keyExchanges.Shutdown(ctx)
	})
	dialer := &client.Dialer{Net: network, HostKeys: s.hostkeys, Keys: s.vault, Logger: s.log,
		Connected: func(t client.Target, c *client.Conn) { keyExchanges.Connected(t, c) }}
	routes := terminal.SavedRoutes(s.hosts)
	if opt.terminalRoutes != nil {
		routes = opt.terminalRoutes
	}
	// Quick SFTP dials without the observer: platform detection follows
	// terminal connections only.
	s.shells = legacyAlgorithmShells{dialer: dialer, settings: s.settings}
	shells := legacyAlgorithmShells{dialer: dialer, settings: s.settings, observe: opt.connectionObserver}
	termCfg := terminal.FromConfig(cfg.Terminal)
	termCfg.TmuxPrefix = cfg.Features.TmuxSessionPrefix
	s.terminal, err = terminal.New(termCfg, terminal.Deps{
		Shells: shells, Profiles: s.hosts, Routes: routes, Log: s.log,
		Connections: shells, DB: s.db, TmuxEnabled: s.tmuxEnabled, Audit: s.audit, Quotas: s.quotas,
		Variants: opt.terminalVariants, GatewayTmuxName: gateway.TmuxName,
		Commands: opt.terminalCommands, Herdr: opt.terminalHerdr,
		Passwords: savedPasswords{s.vault}, RouteRestricted: s.tailnetRouteRestricted, TailscaleAllowed: opt.tailscaleAllowed})
	if err != nil {
		return fmt.Errorf("terminal: %w", err)
	}
	// A SOCKS5 proxy that a persistent session still needs cannot be
	// deleted; an extension may provide another source.
	if s.hosts.Persistent == nil {
		s.hosts.Persistent = s.terminal
	}
	s.closers = append(s.closers, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.terminal.Shutdown(ctx)
	})
	return nil
}

// networkPolicy is the outbound policy of SSH connections (ADR 0010).
// The tailnet rule reads the administrator setting on every decision.
func (s *system) networkPolicy() (*netpolicy.Policy, error) {
	n := s.cfg.Network
	return netpolicy.New(netpolicy.Config{
		BlockInternal: n.BlockInternalSSH, AllowedInternal: n.AllowedInternalNetworks,
		JumpRemoteDNS: n.ProxyJumpRemoteDNS, SOCKSRemoteDNS: n.SOCKSRemoteDNS,
		Tailnet: netpolicy.Tailnet{
			Restricted:          s.tailnetRestricted,
			Interface:           n.TailscaleInterface,
			FeatureEnabled:      n.TailscaleSSHEnabled,
			InterfaceConfigured: s.cfg.Explicit("TAILSCALE_SSH_INTERFACE"),
			FollowsSwitch:       s.tailnetFollowsSwitch,
		},
		Logger: s.log, Audit: s.audit,
	})
}

// tailnetRestricted is the setting tailscale_ssh_restrict_tailnet_routes;
// a failure to read it keeps the restriction (fail closed).
func (s *system) tailnetRestricted() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	app, err := s.settings.App(ctx)
	if err != nil {
		s.log.Warn("tailnet setting unreadable; the restriction applies", "err", err)
		return true
	}
	return app.TailnetRouteRestricted
}

// tailnetFollowsSwitch is the derived setting netpolicy.tailnet_follows_switch
// of an upgraded installation; a failure to read it
// keeps the rule independent of the switch (fail closed).
func (s *system) tailnetFollowsSwitch() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	app, err := s.settings.App(ctx)
	if err != nil {
		s.log.Warn("tailnet setting unreadable; the restriction applies", "err", err)
		return false
	}
	return app.Policy.TailnetFollowsSwitch
}

// tmuxEnabled is the runtime switch tmux_enabled; a failure to read it
// opens the login shell instead of tmux.
func (s *system) tmuxEnabled(ctx context.Context) bool {
	app, err := s.settings.App(ctx)
	if err != nil {
		s.log.Warn("tmux setting unreadable; sessions open without tmux", "err", err)
		return false
	}
	return app.RuntimeFeature("tmux_enabled").Enabled
}

// registerHTTP adds the routes of every capability to the edge's mux.
func (s *system) registerHTTP(mux *http.ServeMux) {
	cfg := s.cfg
	limits := s.factorLimits()
	authAudit := authAudit{s.audit}
	pending := s.flow.SignIn()
	s.flow.Register(mux)
	(&auth.FactorHTTP{MFA: s.mfa, Recovery: s.recovery, Throttle: s.throttle, StepUp: s.stepup, Pending: pending,
		Limits: limits, Root: cfg.ApplicationRoot, Audit: authAudit, Logger: s.log}).Register(mux)
	(&stepup.HTTP{Service: s.stepup, Limits: limits, Logger: s.log}).Register(mux)
	(&totp.HTTP{Service: s.totp, Gates: s.gates, StepUp: s.stepup, Pending: pending, Limits: limits, Audit: authAudit, Logger: s.log}).Register(mux)
	(&session.HTTP{Service: s.sessions, Audit: s.audit, Logger: s.log}).Register(mux)
	(&accounts.HTTP{Accounts: s.accounts, StepUp: s.stepup, Enabled: cfg.Accounts.AdminPanelEnabled, Logger: s.log}).Register(mux)
	(&operations.HTTP{Gates: s.gates, Inventory: securityInventory{db: s.db, accounts: s.accounts, totp: s.totp, passkeys: s.optional.passkeyList,
		github: s.optional.githubIdentity, githubActive: s.optional.githubActive},
		StepUp: s.stepup, MAC: s.ring, Enabled: cfg.Accounts.AdminPanelEnabled, Logger: s.log}).Register(mux)
	(&settings.HTTP{Settings: s.settings, Gates: featureGates{s.gates}, Tour: tourDeployment(cfg, s.lookup, true),
		BasePath: cfg.ApplicationRoot, Logger: s.log}).Register(mux)
	(&hosts.HTTP{Service: s.hosts, Logger: s.log}).Register(mux)
	(&hosts.KeyExchangeHTTP{Service: s.hosts, Users: s.userNames, Enabled: cfg.Accounts.AdminPanelEnabled,
		Logger: s.log}).Register(mux)
	(&hostops.OverviewHTTP{Inventory: overviewInventory{hosts: s.hosts, vault: s.vault}, Trust: hostTrust{s.hostkeys},
		Reach: s.optional.reachability, Logger: s.log}).Register(mux)
	(&hostkey.HTTP{Store: s.hostkeys, Targets: sshTargets{s.hosts}, StepUp: s.stepup, Enabled: cfg.Features.HostKeyManagement, Logger: s.log, Audit: s.audit}).Register(mux)
	s.pages.register(mux)
	mux.Handle("GET /ws", s.realtime)
}

// factorLimits are the rate limits of the factor and step-up routes.
func (s *system) factorLimits() auth.FactorLimits {
	cfg := s.cfg
	return auth.FactorLimits{Limiter: s.limiter, Enabled: cfg.RateLimits.Enabled,
		Login: auth.ParseRule(cfg.RateLimits.Login, ruleLogin), Reauth: auth.ParseRule(cfg.RateLimits.Reauth, ruleReauth),
		ClientAddr: clientAddrString, Settings: s.flow.Settings}
}

func clientAddrString(r *http.Request) string {
	if a := httpapi.ClientAddr(r); a.IsValid() {
		return a.String()
	}
	return ""
}

// userNames maps every account ID to its user name.
func (s *system) userNames(ctx context.Context) (map[int64]string, error) {
	all, err := s.accounts.List(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(all))
	for _, a := range all {
		names[a.ID] = a.Username
	}
	return names, nil
}
