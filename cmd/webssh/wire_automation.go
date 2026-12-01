package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/auth/stepup"
	"github.com/bifrost0x/webssh/internal/automation"
	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/hosts"
	"github.com/bifrost0x/webssh/internal/httpapi"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/migrate/legacy"
	"github.com/bifrost0x/webssh/internal/platform"
	"github.com/bifrost0x/webssh/internal/quota"
	"github.com/bifrost0x/webssh/internal/settings"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/hostkey"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/vault"
)

// automationArea wires the area "automation": automation runbooks and runs (internal/automation).
func automationArea() extension {
	return extension{
		name:    "automation",
		schemas: []store.Schema{automation.Schema()},
		wire: func(sys *system) error {
			// A jobs database that cannot be opened does not stop the
			// start: steps then run in the SSH session (automation.Options).
			path := filepath.Join(sys.cfg.DataDir, keyring.GoDirName, automation.JobsDatabaseName)
			jobs, err := openAutomationJobs(path)
			if err != nil {
				sys.log.Warn("automation: the jobs database could not be opened; steps run in the SSH session and are not "+
					"collected after a restart until it opens again. The file may be deleted: WebSSH creates it again, and "+
					"steps still open on hosts are then no longer collected", "path", path, "error", err)
				jobs = nil
			} else {
				// Registered before the shutdown of the service below, so it
				// closes after the service stopped (closers run backwards).
				sys.closers = append(sys.closers, jobs.Close)
			}
			svc, err := automation.New(automation.Options{
				DB:        sys.db,
				Jobs:      jobs,
				Records:   credentialStores{db: sys.db},
				Passwords: sys.vault,
				Keys:      automationKeys{sys.vault},
				HostTrust: automationTrust{sys.hostkeys},
				Resolver:  sys.hosts,
				Dialer:    automationDialer{sys.shells},
				Switches:  automationSwitches{sys.settings},
				Quotas:    sys.quotas,
				StepUp:    sys.stepup,
				Audit:     sys.audit,
				Facts:     automationFacts{sys.hosts},
				Accepting: func() bool { return !sys.maintenance.Load() },
				Logger:    sys.log,
				// Steps run as jobs on the hosts unless the operator
				// turned it off (AUTOMATION_DETACHED_STEPS).
				Detach: sys.cfg.Features.AutomationDetachedSteps,
				// The hosts of one run work in parallel up to this bound.
				MaxParallelHosts: sys.cfg.Features.AutomationMaxParallelHosts,
				Self:             selfMatch(platform.ReadSelf()),
				Accounts:         scheduleAccounts{sys.accounts, sys.sessions},
				// A run holds the account's data access until its outcome
				// is stored; a deletion waits for it.
				DataAccess: sys.accounts.Gate,
			})
			if err != nil {
				return err
			}
			sys.automation = svc
			cfg := sys.cfg
			sys.automationHTTP = &automation.HTTP{Service: svc, HTTPS: httpapi.ReachedOverHTTPS,
				InsecureLoopback: cfg.Debug && cfg.Profile == config.ProfileHomelab && cfg.Features.AutomationInsecureLoopback,
				Proxied:          cfg.Proxies.Hops > 0,
				Index:            func(r *http.Request) string { return httpapi.BasePath(r) + "/" },
				Logger:           sys.log}
			sys.automationHTTP.Register(sys.edge.Mux())
			unsubscribe := sys.sessions.Subscribe(svc.Revoked)
			sys.closers = append(sys.closers, func() error {
				unsubscribe()
				ctx, cancel := context.WithTimeout(context.Background(), sys.shutdownGrace())
				defer cancel()
				return svc.Shutdown(ctx)
			})
			return nil
		},
		background: func(ctx context.Context, sys *system) {
			sys.background.Go(func() {
				sys.every(ctx, 5*time.Second, func(context.Context) bool {
					sys.automation.Sweep()
					return true
				})
			})
			// Steps that outlived a restart or a lost connection are
			// collected after the start and then every two minutes.
			sys.background.Go(func() {
				sys.automation.Reconcile(ctx)
				sys.every(ctx, 2*time.Minute, func(ctx context.Context) bool {
					sys.automation.Reconcile(ctx)
					return true
				})
			})
		},
		migrate: func(r *legacy.Registry, _ config.Config, _ config.LookupFunc) error {
			return legacy.AddAutomation(r)
		},
	}
}

// openAutomationJobs opens the jobs database of automation, a file of its
// own beside the main database (automation.JobsSchema, ADR 0012).
func openAutomationJobs(path string) (*store.DB, error) {
	ctx := context.Background()
	db, err := store.Open(ctx, path, store.Options{})
	if err != nil {
		return nil, fmt.Errorf("open the automation jobs database: %w", err)
	}
	if err := db.ApplyAll(ctx, automation.JobsSchema()); err != nil {
		return nil, errors.Join(fmt.Errorf("apply the automation jobs schema: %w", err), db.Close())
	}
	if err := db.QuickCheck(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

// selfMatch passes the identity of this process to the probe of a host.
func selfMatch(s platform.Self) remotecmd.SelfMatch {
	return remotecmd.SelfMatch{BootID: s.BootID, ContainerID: s.ContainerID, PID: s.PID, StartTicks: s.StartTicks}
}

// The providers satisfy the consumer interfaces of the area.
var (
	_ automation.Records   = credentialStores{}
	_ automation.Passwords = (*vault.Service)(nil)
	_ automation.Keys      = automationKeys{}
	_ automation.HostTrust = automationTrust{}
	_ automation.Resolver  = (*hosts.Service)(nil)
	_ automation.Dialer    = automationDialer{}
	_ automation.Switches  = automationSwitches{}
	_ automation.Quotas    = (*quota.Policy)(nil)
	_ automation.StepUp    = (*stepup.Service)(nil)
	_ automation.Auditor   = (*audit.Logger)(nil)
	_ automation.Facts     = automationFacts{}
)

// automationKeys binds a run to the public key of each stored key it
// signs in with: replacing the key changes it. The vault opens each
// sealed key once for this, not on every approval check.
type automationKeys struct{ vault *vault.Service }

func (k automationKeys) PublicKey(ctx context.Context, owner int64, keyID string) ([]byte, error) {
	return k.vault.PublicKey(ctx, owner, keyID)
}

// automationTrust is has_trusted_key: a key that is not revoked applies
// to the endpoint, from the user's or the global trust.
type automationTrust struct{ store *hostkey.Store }

func (t automationTrust) Trusted(ctx context.Context, owner int64, host string, port int) (bool, error) {
	reports, err := t.store.Effective(ctx, owner, []hostkey.Target{{Host: host, Port: port, Kind: "ssh"}})
	if err != nil {
		return false, err
	}
	for _, r := range reports {
		for _, k := range r.Keys {
			if k.Status == "effective" {
				return true, nil
			}
		}
	}
	return false, nil
}

// automationDialer opens a run's connection through the shared dialer
// with the per-host legacy algorithm rule.
type automationDialer struct{ shells legacyAlgorithmShells }

func (d automationDialer) Dial(ctx context.Context, t client.Target, ix client.Interaction) (automation.Conn, error) {
	conn, err := d.shells.Dial(ctx, t, ix)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// automationSwitches reads automation_enabled (with AUTOMATION_ENABLED)
// and credentials_enabled.
type automationSwitches struct{ s *settings.Service }

func (w automationSwitches) AutomationEnabled(ctx context.Context) (bool, error) {
	app, err := w.s.App(ctx)
	return err == nil && app.AutomationEnabled, err
}

func (w automationSwitches) CredentialsEnabled(ctx context.Context) (bool, error) {
	app, err := w.s.App(ctx)
	return err == nil && app.CredentialsEnabled, err
}

// automationFacts stores the update and restart facts of a run of the
// read-only maintenance check (_record_maintenance_facts).
type automationFacts struct{ hosts *hosts.Service }

func (f automationFacts) StepFinished(ctx context.Context, owner int64, profileID string, l automation.Login, step automation.Step, r automation.StepResult) error {
	exit := -1
	if r.ExitCode != nil {
		exit = int(*r.ExitCode)
	}
	m, ok := hosts.MaintenanceOfRun(step.Command, step.Sudo, r.Status == automation.StatusSucceeded, exit, r.Truncated, r.Stdout)
	if !ok {
		return nil
	}
	_, err := f.hosts.CacheMaintenance(ctx, owner, profileID, hosts.Login{Host: l.Host, Port: l.Port, User: l.User, JumpHostID: l.JumpHostID}, m, time.Now())
	return err
}
