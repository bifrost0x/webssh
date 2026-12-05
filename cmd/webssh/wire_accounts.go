package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/operations"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/session"
	"github.com/bifrost0x/webssh/internal/store"
)

// accountsArea wires the area "accounts": account administration (internal/accounts, internal/auth, internal/session).
func accountsArea() extension {
	return extension{name: "accounts", wire: wireAccounts}
}

// The providers satisfy the consumer interfaces of the area.
var (
	_ accounts.Sessions      = (*session.Service)(nil)
	_ accounts.RecoveryCodes = (*auth.Recovery)(nil)
	_ accounts.Warner        = (*audit.Logger)(nil)
	_ accounts.Gates         = (*operations.Gates)(nil)
	_ accounts.RoleChanges   = roleChanges{}
)

// roleChanges withdraws an administrator's step-up grants, realtime
// rights and, unless TAILSCALE_SSH_ALLOWED_WEBSSH_USERS lists the account,
// Tailscale SSH terminals on demotion (accounts.RoleChanges).
type roleChanges struct{ sys *system }

func (r roleChanges) DemotedTx(ctx context.Context, tx *store.Tx, userID int64) error {
	if r.sys.stepup == nil {
		return nil
	}
	return r.sys.stepup.RevokeAdminTx(ctx, tx, userID)
}

func (r roleChanges) Demoted(userID int64) {
	if r.sys.fileSources != nil {
		r.sys.fileSources.RightsChanged(userID)
	}
	if r.sys.realtime != nil {
		r.sys.realtime.RightsChanged(userID)
	}
	r.endTailscale(userID)
}

// endTailscale ends the Tailscale SSH terminals of a demoted account that
// may no longer open them. An account that cannot be read loses them too
// (fail closed).
func (r roleChanges) endTailscale(userID int64) {
	allowed := r.sys.optional.tailscaleAllowed
	if r.sys.terminal == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	acc, err := r.sys.accounts.Get(ctx, userID)
	if err == nil && allowed != nil && allowed(principal.Principal{UserID: acc.ID, Username: acc.Username, IsAdmin: acc.IsAdmin}) {
		return
	}
	if n := r.sys.terminal.EndTailscale(userID); n > 0 {
		r.sys.log.Info("Tailscale SSH sessions ended after the account lost the right", "user_id", userID, "sessions", n)
	}
}

// legacyUserDir reports the Python data directory of a user id in
// DATA_DIR, which a deletion records in the quarantine index and never
// changes.
func legacyUserDir(dataDir string) accounts.LegacyUserDir {
	return func(id int64) (string, bool) {
		rel := filepath.ToSlash(filepath.Join("users", "user_"+strconv.FormatInt(id, 10)))
		info, err := os.Lstat(filepath.Join(dataDir, filepath.FromSlash(rel)))
		return rel, err == nil && info.IsDir()
	}
}

// wireAccounts hands the account service what it ends and removes, gives
// the password sign-in its known devices, and
// registers the administration routes and the retired stand-alone
// recovery sign-in.
func wireAccounts(sys *system) error {
	a := sys.accounts
	a.Sessions = sys.sessions
	a.Roles = roleChanges{sys}
	a.Data = accounts.TableSweep{Keep: accounts.DefaultKeep}
	a.Retain = accounts.RetainDir{Root: filepath.Join(sys.cfg.DataDir, keyring.GoDirName, "deleted_users")}
	a.Factors = accounts.TableReset{Tables: accounts.FactorTables}
	a.Recovery = sys.recovery
	a.LegacyDir = legacyUserDir(sys.cfg.DataDir)
	sys.flow.Devices = &auth.Devices{MAC: sys.ring, Cookie: sys.edge.DeviceCookie(), Accounts: a}
	(&accounts.HTTP{Accounts: a, StepUp: sys.stepup, Gates: sys.gates, Enabled: sys.cfg.Accounts.AdminPanelEnabled,
		Logger: sys.log}).RegisterAdmin(sys.edge.Mux())
	(&auth.FactorHTTP{MFA: sys.mfa, Logger: sys.log}).RegisterRecoveryCompat(sys.edge.Mux())
	return nil
}
