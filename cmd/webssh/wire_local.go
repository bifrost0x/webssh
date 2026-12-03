package main

import (
	"context"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/local"
)

// localArea wires the local sources (internal/files/local): directories
// of this server listed in LOCAL_SOURCES_FILE and shared with accounts
// or roles. Without the variable no source exists; the list the page
// asks for is empty and the administration view says so. The file is
// read once at the start: a change needs a restart, and an invalid file
// stops the start.
func localArea() extension {
	return extension{
		name:       "local",
		prepare:    prepareLocal,
		wire:       wireLocal,
		background: probeLocal,
	}
}

func prepareLocal(sys *system) error {
	var defs []local.Definition
	if path := sys.cfg.Files.LocalSourcesFile; path != "" {
		var err error
		if defs, err = local.LoadFile(path); err != nil {
			return err
		}
		sys.log.Info("local sources configured", "count", len(defs))
	}
	protected := local.Protected{Trees: []string{sys.cfg.DataDir}, System: local.DefaultSystem, Exact: local.DefaultExact}
	if tmp, err := backupTempRoot(sys.cfg); err == nil {
		protected.Trees = append(protected.Trees, tmp)
	}
	svc := local.NewService(defs, protected)
	svc.Accounts, svc.Registry, svc.Audit, svc.Logger = sys.accounts, sys.fileSources, sys.audit, sys.log
	svc.Chmod = sftpChmod(sys)
	svc.Register()
	if len(defs) > 0 {
		sys.accounts.Reserved = func(name string) (string, bool) {
			return "LOCAL_SOURCES_FILE", local.Reserves(defs, name)
		}
	}
	sys.localSources = svc
	return nil
}

func wireLocal(sys *system) error {
	sys.realtime.Mount(sys.localSources.Routes()...)
	(&local.HTTP{Service: sys.localSources, Enabled: sys.cfg.Accounts.AdminPanelEnabled,
		Configured: sys.cfg.Files.LocalSourcesFile != ""}).Register(sys.edge.Mux())
	return nil
}

// probeLocal checks every source once after the start and logs the ones
// that cannot be used, so a missing mount shows in the log before a user
// meets it. The check runs in the background: a hanging network mount
// delays nothing.
func probeLocal(ctx context.Context, sys *system) {
	warnOpenGrants(ctx, sys)
	sys.background.Go(func() {
		for _, st := range sys.localSources.Statuses(ctx) {
			if st.State != local.StateReady {
				sys.log.Warn("local source not usable", "source", st.ID, "state", string(st.State))
			}
		}
	})
}

// warnOpenGrants warns about sources shared with every account while
// anyone may register one: a visitor who signs up gets the files.
func warnOpenGrants(ctx context.Context, sys *system) {
	ids := sys.localSources.SharedWithEveryAccount()
	if len(ids) == 0 {
		return
	}
	app, err := sys.settings.App(ctx)
	if err != nil || !app.RegistrationEnabled {
		return
	}
	for _, id := range ids {
		sys.log.Warn("local source shared with every account while registration is open: anyone who registers can use it",
			"source", id)
	}
}

var (
	_ local.Accounts = (*accounts.Service)(nil)
	_ local.Sources  = (*files.Registry)(nil)
)
