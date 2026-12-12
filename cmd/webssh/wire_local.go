package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/local"
	"github.com/bifrost0x/webssh/internal/keyring"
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
	if len(defs) > 0 {
		token, err := markInstance(sys.cfg)
		if err != nil {
			return err
		}
		protected.Token = token
	}
	svc := local.NewService(defs, protected)
	svc.Accounts, svc.Registry, svc.Audit, svc.Logger = sys.accounts, sys.fileSources, sys.audit, sys.log
	svc.ChmodSwitch = chmodSwitchOf(sys)
	svc.Register()
	sys.closers = append(sys.closers, func() error { svc.Close(); return nil })
	if len(defs) > 0 {
		sys.accounts.Reserved = func(name string) (string, bool) {
			return "LOCAL_SOURCES_FILE", local.Reserves(defs, name)
		}
	}
	sys.localSources = svc
	return nil
}

// markInstance writes a new instance token into DATA_DIR/go and into the
// backup directory of this installation, where online backups with
// SECRET_KEY lie. A source then refuses both directories, and DATA_DIR
// above go/, also where another file system shows them under other device
// and inode numbers. The marker of DATA_DIR lies in go/ because the 3.3
// migration compares every other top-level entry of DATA_DIR at each
// start, here and in earlier releases (local.InstanceDir). The token
// changes at every start, so one read or planted while an older release
// left an alias open is worthless. BACKUP_TEMP_DIR itself may be shared
// by several installations and keeps the comparison by ident only. A
// marker that cannot be written stops the start, as an invalid
// LOCAL_SOURCES_FILE does.
func markInstance(cfg config.Config) ([]byte, error) {
	token := local.NewInstanceToken()
	goDir := filepath.Join(cfg.DataDir, keyring.GoDirName)
	if err := os.MkdirAll(goDir, 0o700); err != nil {
		return nil, fmt.Errorf("local sources: DATA_DIR instance marker: %w", err)
	}
	if err := local.WriteInstanceMarker(goDir, token); err != nil {
		return nil, fmt.Errorf("local sources: DATA_DIR instance marker: %w", err)
	}
	ns, err := backupNamespace(cfg)
	if err != nil {
		return nil, fmt.Errorf("local sources: %w", err)
	}
	// The local area is prepared before the backup area creates the
	// namespace (wire_areas.go), so it is created here.
	if err := os.MkdirAll(ns, 0o700); err != nil {
		return nil, fmt.Errorf("local sources: BACKUP_TEMP_DIR: %w", err)
	}
	if err := local.WriteInstanceMarker(ns, token); err != nil {
		return nil, fmt.Errorf("local sources: BACKUP_TEMP_DIR instance marker: %w", err)
	}
	return token, nil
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
			// An unverified or partly checked source logged its reason
			// when it was searched.
			if st.State != local.StateReady && st.State != local.StateUnverified && st.State != local.StatePartial {
				sys.log.Warn("local source not usable: "+localRemedy(st.State), "source", st.ID, "path", st.Path, "state", string(st.State))
			}
		}
	})
}

// localRemedy says what the operator can do about a source that cannot
// be used.
func localRemedy(st local.State) string {
	switch st {
	case local.StateMissing:
		return "the directory does not exist; check the path and the volume mount"
	case local.StateNoAccess:
		return "the WebSSH process may not open the directory; give its user read access"
	case local.StateMarkerMissing:
		return "the marker file is missing; the volume is probably not mounted"
	case local.StateBlocked:
		return "the directory overlaps a directory WebSSH protects, such as DATA_DIR; share a directory that does not contain it"
	case local.StateNotResponding:
		return "calls to the directory hang; check the network mount"
	}
	return "see the earlier log lines of the source"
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
