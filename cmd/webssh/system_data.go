package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/migrate/legacy"
	"github.com/bifrost0x/webssh/internal/platform"
	"github.com/bifrost0x/webssh/internal/realtime"
	"github.com/bifrost0x/webssh/internal/store"
)

// bootstrapConfig resolves the configuration in the order of config.Bootstrap:
// DATA_DIR, the prepared data directory, SECRET_KEY, then everything
// else. The warnings go to the start-up log.
func bootstrapConfig(lookup config.LookupFunc, log *slog.Logger) (config.Config, error) {
	cfg, warnings, err := config.Bootstrap(lookup, func(dir string) error {
		_, err := platform.PrepareDataDir(dir)
		return err
	})
	if err != nil {
		return config.Config{}, err
	}
	switch done, err := completeRotation(context.Background(), cfg); {
	case err != nil:
		return config.Config{}, fmt.Errorf("complete the interrupted secret rotation: %w", err)
	case done:
		log.Warn("secret rotation", "message", "an interrupted rotation of SECRET_KEY was completed: "+
			"the new secret from the Go directory is now in DATA_DIR/secret_key")
		if cfg, warnings, err = config.Bootstrap(lookup, func(dir string) error {
			_, err := platform.PrepareDataDir(dir)
			return err
		}); err != nil {
			return config.Config{}, err
		}
	}
	switch done, err := activateSecretRestore(context.Background(), cfg, lookup, log); {
	case err != nil:
		return config.Config{}, err
	case done:
		log.Info("restore", "message", "the restored backup brought its own SECRET_KEY; it is now in DATA_DIR/secret_key")
		if cfg, warnings, err = config.Bootstrap(lookup, func(dir string) error {
			_, err := platform.PrepareDataDir(dir)
			return err
		}); err != nil {
			return config.Config{}, err
		}
	}
	logStartupWarnings(log, warnings)
	if desc, err := platform.DescribeDataDir(cfg.DataDir); err == nil {
		log.Info("data directory", "path", cfg.DataDir, "access", desc)
	}
	return cfg, nil
}

// legacyOrigin evaluates the realtime origin rule of the Python
// configuration for the migration record.
func legacyOrigin(cfg config.Config) legacy.OriginRule {
	cidrs := prefixStrings(cfg.Proxies.CIDRs)
	keep := keepLegacyScheme(cfg)
	evidence := fmt.Sprintf("CORS_ORIGINS=%s SOCKETIO_ALLOW_ANY_ORIGIN=%t TRUSTED_PROXIES=%d TRUSTED_PROXY_CIDRS=%s",
		corsLabel(cfg), cfg.Origins.SkipSameOrigin, cfg.Proxies.Hops, strings.Join(cidrs, ","))
	return legacy.OriginRule{KeepLegacyScheme: keep, Evidence: evidence}
}

// keepLegacyScheme is realtime.KeepLegacySchemeRule for cfg.
func keepLegacyScheme(cfg config.Config) bool {
	return realtime.KeepLegacySchemeRule(cfg.Origins.AllowAny, cfg.Origins.SkipSameOrigin, cfg.Proxies.Hops, prefixStrings(cfg.Proxies.CIDRs))
}

func corsLabel(cfg config.Config) string {
	if cfg.Origins.AllowAny {
		return "*"
	}
	return strconv.Itoa(len(cfg.Origins.List)) + " origins"
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// startMigration runs the start-up state machine of the migration.
// It holds the Go lock until the returned
// Startup is closed. A state that must not start is a *legacy.StopError.
func startMigration(ctx context.Context, cfg config.Config, lookup config.LookupFunc, log *slog.Logger) (*legacy.Startup, error) {
	o, err := migrationOptions(cfg, lookup)
	if err != nil {
		return nil, err
	}
	o.BeforeStart = activateRestore(cfg, log)
	st, err := legacy.Start(ctx, o)
	if err != nil {
		if stop, ok := errors.AsType[*legacy.StopError](err); ok {
			log.Error("migration stop", "state", string(stop.State), "code", stop.Code, "entity", stop.Entity,
				"user_id", stop.UserID, "record", stop.Record, "message", stop.Message, "error", stop.Err)
		}
		return nil, fmt.Errorf("start-up check: %w", err)
	}
	log.Info("data state", "state", string(st.State), "meaning", dataStateMeaning(st.State), "migrated", st.Migrated)
	if st.Migrated {
		log.Info("migration completed", "report", st.ReportPath)
	}
	for _, w := range st.Warnings {
		log.Warn("migration", "code", w.Code, "user_id", w.UserID, "count", w.Count, "message", w.Message)
	}
	return st, nil
}

// openStore opens the Go database, applies every schema of this build and
// binds the keyring to it: a database without a key identifier (a new
// installation) records the ring's, any other must match it (state S9).
func openStore(ctx context.Context, cfg config.Config, st *legacy.Startup) (*store.DB, *keyring.Ring, error) {
	material, err := keyring.LoadOrCreateMaterial(cfg.DataDir, st.State != legacy.S0)
	if err != nil {
		return nil, nil, fmt.Errorf("keyring material: %w", err)
	}
	ring, err := keyring.Open(cfg.SecretKey.Bytes(), material)
	clear(material)
	if err != nil {
		return nil, nil, fmt.Errorf("keyring: %w", err)
	}
	db, err := store.Open(ctx, filepath.Join(cfg.DataDir, keyring.GoDirName, keyring.DatabaseName), store.Options{})
	if err != nil {
		return nil, nil, fmt.Errorf("open database: %w", err)
	}
	fail := func(err error) (*store.DB, *keyring.Ring, error) {
		return nil, nil, errors.Join(err, db.Close())
	}
	if err := db.ApplyAll(ctx, schemas()...); err != nil {
		return fail(fmt.Errorf("apply schemas: %w", err))
	}
	stored, err := legacy.StoredKeyID(ctx, db)
	if err != nil {
		return fail(fmt.Errorf("read key identifier: %w", err))
	}
	if stored == "" {
		if err := legacy.RecordKeyID(ctx, db, ring.KeyID()); err != nil {
			return fail(fmt.Errorf("record key identifier: %w", err))
		}
	} else if err := ring.Verify(stored); err != nil {
		return fail(fmt.Errorf("keyring does not match the database: %w", err))
	}
	return db, ring, nil
}

// schemas are the store schemas of this build: the migration record, the
// capabilities and every registered extension. A schema appears once.
func schemas() []store.Schema {
	out := append([]store.Schema{legacy.RecordSchema()}, capabilitySchemas()...)
	for _, e := range extensions {
		for _, s := range e.schemas {
			if !slices.ContainsFunc(out, func(o store.Schema) bool { return o.Owner == s.Owner }) {
				out = append(out, s)
			}
		}
	}
	return out
}

// plaintextKeySealed is the migration warning of an SSH key that Python
// kept in plain text and that the migration sealed.
const plaintextKeySealed = "plaintext_key_sealed"

// securityAuditor is the part of the audit log the migration events use.
type securityAuditor interface {
	SecurityWarning(event string, kv ...any)
}

// auditMigration records the security-relevant outcome of a migration
// this start ran in the audit log: one event per SSH key that was stored
// in plain text and is sealed now.
func auditMigration(a securityAuditor, st *legacy.Startup) {
	if st == nil || !st.Migrated || st.Report == nil {
		return
	}
	for _, e := range st.Report.Entities {
		for _, w := range e.Warnings {
			if w.Code == plaintextKeySealed {
				a.SecurityWarning("MIGRATION_PLAINTEXT_KEY_SEALED", "entity", e.Entity, "user_id", w.UserID, "count", w.Count)
			}
		}
	}
}

const bootstrapRegistrationVariable = "BOOTSTRAP_REGISTRATION_ENABLED"

// warnAccountStart warns about BOOTSTRAP_REGISTRATION_ENABLED only while
// it has an effect: while no account exists, the first browser
// registration becomes the administrator. With accounts (a migrated or restored installation) the
// variable does nothing, and the warning would be misleading. Independent
// of the variable, every start warns while no account holds
// administrator rights (warn_if_no_admin), for instance after all
// administrators were demoted or with LDAP or GitHub accounts only.
// With the bootstrap disabled, an open registration never creates an
// administrator, and the warning says so.
func warnAccountStart(ctx context.Context, cfg config.Config, registration bool, acc interface {
	HasAccounts(context.Context) (bool, error)
	HasAdmin(context.Context) (bool, error)
}, log *slog.Logger) error {
	has, err := acc.HasAccounts(ctx)
	if err != nil {
		return fmt.Errorf("accounts: %w", err)
	}
	bootstrap := cfg.Accounts.BootstrapRegistrationEnabled && !has
	admin, err := acc.HasAdmin(ctx)
	if err != nil {
		return fmt.Errorf("accounts: %w", err)
	}
	switch {
	case admin:
	case bootstrap:
		// One line for both facts: the open registration is the reason
		// no administrator exists yet.
		log.Warn("No administrator account exists. One-time browser registration is available until the first account is created. Do not expose an unclaimed instance to untrusted networks.",
			"kind", string(config.WarnSecurity), "variable", bootstrapRegistrationVariable)
	case registration && !has:
		log.Warn("No administrator account exists. Registration refuses every account until one exists, because BOOTSTRAP_REGISTRATION_ENABLED is false. Run webssh create-admin from a trusted host, or enable the bootstrap registration.",
			"kind", string(config.WarnSecurity), "variable", "REGISTRATION_ENABLED")
	case registration && !cfg.Accounts.BootstrapRegistrationEnabled:
		log.Warn("No administrator account exists. Registration is open, but registered accounts never become administrators while BOOTSTRAP_REGISTRATION_ENABLED is false. Run webssh create-admin from a trusted host, or enable the bootstrap registration.",
			"kind", string(config.WarnSecurity), "variable", "REGISTRATION_ENABLED")
	default:
		log.Warn("No administrator account exists. Run webssh create-admin from a trusted host.")
	}
	return nil
}

// dataStateMeaning spells out a start-up state for the log; the state
// code stays beside it because the documentation and reports use it.
func dataStateMeaning(s legacy.State) string {
	switch s {
	case legacy.S0:
		return "new data directory"
	case legacy.S1:
		return "data of 3.3 found, migrated now"
	case legacy.S2:
		return "existing data"
	case legacy.S4:
		return "existing data, 3.3 data removed"
	case legacy.S5:
		return "existing data, 3.3 data missing"
	case legacy.S6:
		return "interrupted migration cleaned up"
	}
	return "see the upgrade documentation"
}
