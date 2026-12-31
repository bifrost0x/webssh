package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/auth/local"
	"github.com/bifrost0x/webssh/internal/auth/stepup"
	"github.com/bifrost0x/webssh/internal/auth/totp"
	"github.com/bifrost0x/webssh/internal/automation"
	cmdlib "github.com/bifrost0x/webssh/internal/commands"
	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/files"
	localsrc "github.com/bifrost0x/webssh/internal/files/local"
	"github.com/bifrost0x/webssh/internal/hostops"
	"github.com/bifrost0x/webssh/internal/hosts"
	"github.com/bifrost0x/webssh/internal/httpapi"
	"github.com/bifrost0x/webssh/internal/jobs"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/migrate/legacy"
	"github.com/bifrost0x/webssh/internal/netpolicy"
	"github.com/bifrost0x/webssh/internal/operations"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/quota"
	"github.com/bifrost0x/webssh/internal/realtime"
	"github.com/bifrost0x/webssh/internal/session"
	"github.com/bifrost0x/webssh/internal/settings"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/hostkey"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/terminal"
	"github.com/bifrost0x/webssh/internal/transfer"
	"github.com/bifrost0x/webssh/internal/vault"
)

// bootInput is what a start of the server gets from its caller.
type bootInput struct {
	lookup config.LookupFunc
	log    *slog.Logger
	// console receives the copy of the audit log; nil writes none.
	console io.Writer
	// stopping reports that the shutdown began (readiness).
	stopping func() bool
	// fastHashing selects cheap password hashing (end-to-end suite only).
	fastHashing bool
	// network replaces the outbound dialer of the SSH client (end-to-end
	// suite only); nil uses the network policy.
	network func(*netpolicy.Policy) client.Network
}

// optional holds the dependencies that capabilities built in parallel
// provide through an extension's prepare hook. Nil means: not in this
// build, and every consumer handles that.
type optional struct {
	passkeys       stepup.Passkeys
	passkeyFactor  auth.Factor
	passkeyCount   auth.DurableFactor
	passkeyTarget  stepup.TargetCheck
	passkeyList    func(ctx context.Context, userID int64) ([]operations.Credential, error)
	persistent     hosts.PersistentSessions
	featureReady   map[string]operations.Readiness
	terminalRoutes terminal.SavedRoutes
	// ldapStepUp offers the LDAP step-up proof; sessionGate runs before
	// every authenticated request and realtime connection (LDAP
	// revalidation); standing checks the directory before every new
	// session and step-up grant. All come from the area "ldap".
	ldapStepUp  stepup.Directory
	sessionGate func(ctx context.Context, p principal.Principal) error
	standing    func(ctx context.Context, userID int64) error
	// githubActive reports active GitHub sign-in; githubIdentity returns
	// an account's GitHub identity (area "github"). Nil: none.
	githubActive   func(ctx context.Context) bool
	githubIdentity func(ctx context.Context, userID int64) (*operations.Credential, error)
	// terminalVariants, hostVariants and tailscaleAllowed come from the
	// gateway area (wire_gateway.go).
	terminalVariants terminal.Variants
	hostVariants     hosts.Variants
	tailscaleAllowed func(principal.Principal) bool
	// terminalCommands resolves the command and command-set startup modes
	// (area "commands"); terminalHerdr grants Herdr (area "terminal").
	terminalCommands terminal.Commands
	// hostCommands checks the command and set references of saved hosts;
	// commandLibrary is the library itself (area "commands").
	hostCommands   hosts.CommandRefs
	commandLibrary *cmdlib.Library
	terminalHerdr  terminal.HerdrGrants
	// sharedHosts are the hosts accounts share (area "sharing").
	sharedHosts *sharedHosts
	// discoveryAvailable is host_discovery_available of the pages,
	// reachability the overview's reachability check and
	// connectionObserver sees every new terminal connection (area
	// "discovery", wire_discovery.go). Nil: none.
	discoveryAvailable func(context.Context, principal.Principal) bool
	reachability       *hostops.Reachability
	connectionObserver func(client.Target, *client.Conn)
	// refreshMachines reads the machines of a saved Proxmox host again.
	refreshMachines func(owner int64, s terminal.SessionConn)
	// passkeyPlaceholder stores a passkey that never authenticates (end-to-
	// end seed only).
	//lint:ignore U1000 read by the end-to-end build (e2e.go)
	passkeyPlaceholder func(ctx context.Context, userID int64, name, credentialID string, transports []string) error
}

// system is the wired server: the data directory, the store, the keyring
// and every capability of this build.
type system struct {
	cfg      config.Config
	log      *slog.Logger
	startup  *legacy.Startup
	db       *store.DB
	ring     *keyring.Ring
	audit    *audit.Logger
	optional optional

	maintenance maintenance

	accounts *accounts.Service
	local    *local.Provider
	sessions *session.Service
	settings *settings.Service
	// chmodSwitch is the cached admin switch sftp_chmod_enabled the file
	// sources read on every use (chmodSwitchOf).
	chmodSwitch     func() bool
	chmodSwitchOnce sync.Once
	gates           *operations.Gates
	mfa             *auth.MFA
	recovery        *auth.Recovery
	throttle        *auth.Throttle
	totp            *totp.Service
	stepup          *stepup.Service
	flow            *auth.Flow
	limiter         *auth.Limiter
	vault           *vault.Service
	hosts           *hosts.Service
	notes           *hostops.Notes
	hostkeys        *hostkey.Store
	policy          *netpolicy.Policy
	terminal        *terminal.Manager
	// shells is the SSH dialer with the per-host legacy setting; Quick
	// SFTP dials through it like the terminal.
	shells   legacyAlgorithmShells
	realtime *realtime.Server
	quotas   *quota.Policy  // wire_jobs.go
	jobs     *jobs.Registry // wire_jobs.go
	// automation is the run engine; the schedules start their runs on it.
	automation *automation.Service // wire_automation.go
	// automationHTTP holds the HTTPS rule of the automation routes
	// (AUTOMATION_ALLOW_INSECURE_LOOPBACK); the schedule routes share it.
	automationHTTP *automation.HTTP
	// schedules are the automation schedules (wire_schedules.go).
	schedules *automation.Schedules
	edge      *httpapi.Handler
	pages     *pages

	// The file workspace (wire_files.go); backend areas register their
	// source kinds on fileSources.
	fileSources *files.Registry
	// localSources shares the directories of LOCAL_SOURCES_FILE (area
	// "local", wire_local.go).
	localSources *localsrc.Service
	files        *files.Service
	// Transfers (wire_transfers.go).
	transfers *transfer.Manager

	background     sync.WaitGroup
	stopBackground context.CancelFunc
	closers        []func() error

	// lookup is the environment the system was built from.
	lookup config.LookupFunc
	// restart closes when the system asks the server to shut it down and
	// build it again (after a restore was staged).
	restart     chan struct{}
	restartOnce sync.Once
}

// requestRestart asks the server to restart the system once.
func (s *system) requestRestart() {
	s.restartOnce.Do(func() { close(s.restart) })
}

// openSystem starts WebSSH on its data directory: configuration, the
// migration state machine, store and keyring, then every capability. On
// failure everything opened so far is closed again.
func openSystem(ctx context.Context, in bootInput) (sys *system, err error) {
	cfg, err := bootstrapConfig(in.lookup, in.log)
	if err != nil {
		return nil, err
	}
	sys = &system{cfg: cfg, log: in.log, lookup: in.lookup, restart: make(chan struct{})}
	defer func() {
		if err != nil {
			err = errors.Join(err, sys.close())
			sys = nil
		}
	}()
	if sys.startup, err = startMigration(ctx, cfg, in.lookup, in.log); err != nil {
		return sys, err
	}
	sys.closers = append(sys.closers, sys.startup.Close)
	if sys.db, sys.ring, err = openStore(ctx, cfg, sys.startup); err != nil {
		return sys, err
	}
	sys.closers = append(sys.closers, sys.db.Close)
	if sys.audit, err = audit.Open(filepath.Join(cfg.DataDir, keyring.LogsDirName),
		audit.Options{MaxBytes: cfg.Audit.LogMaxBytes, BackupCount: cfg.Audit.BackupCount, Console: in.console, Seal: auditSeal(sys.ring)}); err != nil {
		return sys, fmt.Errorf("audit log: %w", err)
	}
	sys.closers = append(sys.closers, sys.audit.Close)
	if err := sys.audit.SealError(); err != nil {
		in.log.Warn("the audit log is written without its seal; `webssh audit verify` cannot vouch for these lines", "err", err)
	}
	auditMigration(sys.audit, sys.startup)
	if err := sys.buildCore(ctx, in); err != nil {
		return sys, err
	}
	for _, e := range extensions {
		if e.prepare != nil {
			if err := e.prepare(sys); err != nil {
				return sys, fmt.Errorf("extension %s: %w", e.name, err)
			}
		}
	}
	if err := sys.buildCapabilities(in); err != nil {
		return sys, err
	}
	if err := sys.buildEdges(in); err != nil {
		return sys, err
	}
	sys.startBackground(ctx)
	return sys, nil
}

// buildCore wires the accounts, sessions and settings that everything
// else depends on, and applies the start-up rules of the accounts.
func (s *system) buildCore(ctx context.Context, in bootInput) error {
	cfg := s.cfg
	params := local.DefaultParams
	if in.fastHashing {
		params = local.Params{Memory: 64, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}
	}
	hasher, err := local.NewHasher(params, 0)
	if err != nil {
		return fmt.Errorf("password hasher: %w", err)
	}
	s.accounts = &accounts.Service{DB: s.db, Admins: accounts.Admins(cfg.Accounts.AdminUsers), Audit: s.audit, Logger: s.log,
		Gate: accounts.NewGate(), EndGrantsTx: stepup.RevokeAccountTx}
	s.local = &local.Provider{DB: s.db, Accounts: s.accounts, Hasher: hasher, Logger: s.log}
	s.accounts.Credentials = s.local
	s.settings = settings.New(s.db, settingsEnvironment(cfg, in.lookup))
	s.sessions = session.New(s.db, s.ring, s.accounts, sessionDurations{s.settings})
	// The first call notes the journal position; later revocations of
	// other processes are followed from here on (background.go).
	if _, err := s.sessions.FollowRevocations(ctx); err != nil {
		return fmt.Errorf("session revocation journal: %w", err)
	}
	if err := s.accounts.Normalize(ctx); err != nil {
		return fmt.Errorf("account start-up rules: %w", err)
	}
	if err := s.syncSettingsEnvironment(ctx); err != nil {
		return err
	}
	if moved, err := s.settings.AdoptDefaultTheme(ctx); err != nil {
		return fmt.Errorf("default theme: %w", err)
	} else if moved > 0 {
		s.log.Info("accounts with the previous default theme use the new one", "accounts", moved)
	}
	app, err := s.settings.App(ctx)
	if err != nil {
		return fmt.Errorf("application settings: %w", err)
	}
	if err := warnAccountStart(ctx, cfg, app.RegistrationEnabled, s.accounts, s.log); err != nil {
		return err
	}
	if err := s.audit.SetBackupCount(app.AuditBackupCount); err != nil {
		s.log.Warn("audit log backup count not applied", "err", err)
	}
	for _, m := range app.MaterialisedSettings() {
		s.log.Info("setting carried over from the previous release", "setting", m.Setting, "value", m.Value, "rule", m.Rule)
	}
	s.optional.featureReady = featureReadiness()
	return s.buildRuntime()
}

// close releases everything in reverse order of opening; the Go lock is
// released last. It is safe to call on a partly opened system.
func (s *system) close() error {
	if s.stopBackground != nil {
		s.stopBackground()
		s.background.Wait()
	}
	var errs []error
	for _, v := range slices.Backward(s.closers) {
		errs = append(errs, v())
	}
	s.closers = nil
	return errors.Join(errs...)
}

// drain ends the long-lived work at shutdown: the realtime connections
// first (close code 4503), then the file sources on terminal sessions,
// then the terminal sessions, then the background jobs.
func (s *system) drain(ctx context.Context) error {
	var errs []error
	if s.realtime != nil {
		errs = append(errs, s.realtime.Shutdown(ctx))
	}
	if s.fileSources != nil {
		// Before the terminals close their connections, so the file
		// sources on them can still delete the temporary files of the
		// uploads they interrupt.
		s.fileSources.CloseSessionSources()
	}
	if s.terminal != nil {
		errs = append(errs, s.terminal.Shutdown(ctx))
	}
	if s.jobs != nil {
		errs = append(errs, s.jobs.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

// shutdownGrace is RUNTIME_SHUTDOWN_GRACE_SECONDS, or the default.
func (s *system) shutdownGrace() time.Duration {
	if s.cfg.ShutdownGrace > 0 {
		return s.cfg.ShutdownGrace
	}
	return shutdownGrace
}
