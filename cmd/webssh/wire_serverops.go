package main

import (
	"context"

	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/auth/stepup"
	"github.com/bifrost0x/webssh/internal/hostops"
	"github.com/bifrost0x/webssh/internal/hosts"
	"github.com/bifrost0x/webssh/internal/settings"
	"github.com/bifrost0x/webssh/internal/terminal"
)

// serveropsArea wires the area "serverops": server operations, insights and Herdr (internal/hostops, internal/ssh/remotecmd).
func serveropsArea() extension {
	return extension{
		name: "serverops",
		wire: func(sys *system) error {
			switches := serverSwitches{sys.settings}
			live := liveSessions{sys.terminal}
			ops := &hostops.Operations{Sessions: live, Switches: switches, StepUp: sys.stepup, Audit: sys.audit, Logger: sys.log}
			ops.Register(sys.edge.Mux())
			unsubscribe := sys.sessions.Subscribe(ops.Revoked)
			sys.closers = append(sys.closers, func() error { unsubscribe(); return nil })
			// The overview is the terminal's Herdr decision (wire_terminal.go),
			// read again on every snapshot request.
			diag := &hostops.Diagnostics{Sessions: live, Switches: switches, Herdr: herdrGrants{sys}, Log: sys.log,
				HerdrPerMinute: sys.cfg.Terminal.MaxConnectionsPerUser * 12}
			sys.realtime.Mount(diag.Routes()...)
			maps := &hostops.ServiceMaps{Sessions: live, Switch: switches, Audit: sys.audit, App: hosts.ServiceOfImage, Log: sys.log}
			if refresh := sys.optional.refreshMachines; refresh != nil {
				maps.Machines = func(owner int64, id string) {
					if s, err := sys.terminal.SessionConn(owner, id); err == nil && s.ProfileID != "" {
						refresh(owner, s)
					}
				}
			}
			sys.realtime.Mount(maps.Routes()...)
			return nil
		},
	}
}

var (
	_ hostops.Sessions         = liveSessions{}
	_ hostops.Switches         = serverSwitches{}
	_ hostops.HerdrOverview    = herdrGrants{}
	_ hostops.ServiceMapSwitch = serverSwitches{}
	_ hostops.StepUp           = (*stepup.Service)(nil)
	_ hostops.Auditor          = (*audit.Logger)(nil)
)

// fixtureLive finds the Herdr fixture sessions of the end-to-end build
// (e2e.go); nil in every other build.
var fixtureLive func(m *terminal.Manager, owner int64, id string) (hostops.Live, bool)

// liveSessions adapts the terminal's connected sessions
// (terminal.Manager.SessionConn) to hostops: commands run on a separate
// channel of the session's own connection, which stays the session's.
type liveSessions struct{ m *terminal.Manager }

func (l liveSessions) Live(owner int64, id string) (hostops.Live, bool) {
	if l.m == nil {
		return hostops.Live{}, false
	}
	s, err := l.m.SessionConn(owner, id)
	if err != nil {
		if fixtureLive != nil {
			return fixtureLive(l.m, owner, id)
		}
		return hostops.Live{}, false
	}
	return hostops.Live{Exec: s.Conn, Forward: s.Conn.DialListener, Host: s.Host, Port: s.Port, Username: s.Username, ProfileID: s.ProfileID,
		Herdr: s.Herdr, UseHerdr: s.UseHerdr, Done: s.Done}, true
}

// serverSwitches reads the integration switches; a failure to read them
// counts as off (fail closed).
type serverSwitches struct{ s *settings.Service }

func (w serverSwitches) app(ctx context.Context) (settings.App, bool) {
	if w.s == nil {
		return settings.App{}, false
	}
	app, err := w.s.App(ctx)
	return app, err == nil
}

func (w serverSwitches) ServerOperationsEnabled(ctx context.Context) bool {
	app, ok := w.app(ctx)
	return ok && app.RuntimeFeature("server_operations_enabled").Enabled
}

func (w serverSwitches) ServiceMapEnabled(ctx context.Context) bool {
	app, ok := w.app(ctx)
	return ok && app.Policy.ServiceMap
}

func (w serverSwitches) HerdrEnabled(ctx context.Context) bool {
	app, ok := w.app(ctx)
	return ok && app.HerdrEnabled
}
