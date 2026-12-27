package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/auth/ldap"
	"github.com/bifrost0x/webssh/internal/auth/stepup"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/settings"
	"github.com/bifrost0x/webssh/internal/sharing"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/terminal"
)

// shareRecheckInterval is how long a session may outlive a share that ran
// out, whose owner was locked or whose host changed. A share that is ended
// and the switch of the administration take effect at once.
const shareRecheckInterval = 30 * time.Second

// ruleHostShare bounds how often an account may try to share a host.
var ruleHostShare = auth.Rule{Limit: 20, Window: time.Minute}

// sharingArea wires the area "sharing": saved hosts shared with other accounts (internal/sharing).
func sharingArea() extension {
	return extension{
		name: "sharing",
		prepare: func(sys *system) error {
			h := sharedHosts{sys: sys}
			h.service = &sharing.Service{Store: sys.settings, Hosts: h, Accounts: shareAccounts{sys}, Audit: sys.audit,
				Enabled: func(ctx context.Context) (bool, error) {
					app, err := sys.settings.App(ctx)
					return app.Policy.HostSharing, err
				},
				Changed: func(ctx context.Context) { recheckShares(ctx, sys) },
			}
			sys.optional.sharedHosts = &h
			return nil
		},
		wire: func(sys *system) error {
			limits := sys.factorLimits()
			(&sharing.HTTP{Service: sys.optional.sharedHosts.service, StepUp: sys.stepup, Admin: sys.cfg.Accounts.AdminPanelEnabled, Logger: sys.log,
				Limited: func(r *http.Request, userID int64) bool {
					return limits.UserLimited(r, userID, "host_share", ruleHostShare)
				}}).Register(sys.edge.Mux())
			return nil
		},
		background: func(ctx context.Context, sys *system) {
			sys.background.Go(func() {
				sys.every(ctx, shareRecheckInterval, func(ctx context.Context) bool {
					recheckShares(ctx, sys)
					return true
				})
			})
		},
	}
}

var (
	_ sharing.Store        = (*settings.Service)(nil)
	_ sharing.Hosts        = sharedHosts{}
	_ sharing.Accounts     = shareAccounts{}
	_ sharing.Auditor      = (*audit.Logger)(nil)
	_ sharing.StepUp       = (*stepup.Service)(nil)
	_ terminal.SharedHosts = sharedHosts{}
)

// recheckShares ends the terminal sessions of shares that no longer hold,
// also when the request that ended one is gone.
func recheckShares(ctx context.Context, sys *system) {
	if n := sys.terminal.RecheckShares(context.WithoutCancel(ctx)); n > 0 {
		sys.log.Info("sessions on shared hosts ended", "count", n)
	}
}

// shareAccounts adapts the accounts to sharing.Accounts.
type shareAccounts struct{ sys *system }

func (a shareAccounts) ByID(ctx context.Context, id int64) (sharing.Account, error) {
	acc, err := a.sys.accounts.Get(ctx, id)
	return a.account(ctx, acc, err)
}

func (a shareAccounts) ByName(ctx context.Context, username string) (sharing.Account, error) {
	acc, err := a.sys.accounts.ByUsername(ctx, username)
	return a.account(ctx, acc, err)
}

// account treats an account its directory has to confirm again as locked:
// its own sessions ended too.
func (a shareAccounts) account(ctx context.Context, acc accounts.Account, err error) (sharing.Account, error) {
	if err != nil {
		return sharing.Account{}, err
	}
	var pending bool
	err = a.sys.db.Read(ctx, func(tx *store.Tx) (err error) {
		pending, _, err = ldap.RevalidationTx(ctx, tx, acc.ID)
		return err
	})
	if err != nil {
		return sharing.Account{}, fault.Wrap(fault.StorageError, err, "")
	}
	return sharing.Account{ID: acc.ID, Username: acc.Username, Usable: !acc.IsLocked && !pending}, nil
}

// sharedHosts reads the hosts of an owner for the shares and opens them
// for the recipients.
type sharedHosts struct {
	sys     *system
	service *sharing.Service
}

// Host implements sharing.Hosts.
func (h sharedHosts) Host(ctx context.Context, owner int64, hostID string) (sharing.Host, error) {
	t, err := h.sys.hosts.Resolve(ctx, owner, hostID)
	if err != nil {
		return sharing.Host{}, err
	}
	return sharing.Host{Name: t.Display.Name, Address: t.Hop.Host, Port: t.Hop.Port, Username: t.Hop.User, Target: targetDigest(t)}, nil
}

var (
	errShareVariant   = fault.Refused(fault.NotAvailable, "host_share_unsupported", "Hosts behind an SSH gateway and Tailscale SSH hosts cannot be shared.")
	errSharePassword  = fault.Refused(fault.Conflict, "host_share_password", "Assign saved passwords to this host and its route first. A shared host cannot ask for them.")
	errShareUntrusted = fault.Refused(fault.Conflict, "host_share_unverified", "Connect to this host once yourself first, so that its host key is known.")
)

// CheckShareable implements sharing.Hosts.
func (h sharedHosts) CheckShareable(ctx context.Context, owner int64, hostID string) error {
	t, err := h.sys.hosts.Resolve(ctx, owner, hostID)
	if err != nil {
		return err
	}
	if terminal.NeedsVariant(t) {
		return errShareVariant
	}
	var passwords []string
	if t.Hop.Auth.KeyID == "" {
		passwords = append(passwords, hostID)
	}
	if len(t.Jumps) > 0 && t.Jumps[0].Auth.KeyID == "" {
		passwords = append(passwords, "jump:"+t.Display.JumpHostID)
	}
	if t.Proxy != nil && t.Proxy.Username != "" {
		passwords = append(passwords, "socks:"+t.Display.SOCKSProxyID)
	}
	for _, id := range passwords {
		if _, err := (savedPasswords{h.sys.vault}).assigned(ctx, owner, id); err != nil {
			if fault.Is(err, fault.StorageError) {
				return err
			}
			return errSharePassword
		}
	}
	for _, hop := range append([]client.Hop{t.Hop}, t.Jumps...) {
		known, err := (hostTrust{h.sys.hostkeys}).Trusted(ctx, owner, hop.Host, hop.Port)
		if err != nil {
			return err
		}
		if !known {
			return errShareUntrusted
		}
	}
	return nil
}

// Open implements terminal.SharedHosts.
func (h sharedHosts) Open(ctx context.Context, p principal.Principal, shareID string) (client.Target, string, error) {
	grant, err := h.service.Use(ctx, p.UserID, shareID)
	if err != nil {
		return client.Target{}, "", err
	}
	// The directory decides about the owner as about their own sign-in. Its
	// refusal is not about the caller, whose session goes on.
	if confirm := h.sys.optional.standing; confirm != nil {
		if err := confirm(ctx, grant.Owner); fault.Is(err, fault.AuthenticationNeeded) {
			return client.Target{}, "", sharing.Missing()
		} else if err != nil {
			return client.Target{}, "", err
		}
	}
	t, err := h.sys.hosts.Resolve(ctx, grant.Owner, grant.HostID)
	if err != nil {
		return client.Target{}, "", err
	}
	if targetDigest(t) != grant.Target {
		return client.Target{}, "", sharing.Changed()
	}
	return t, grant.OwnerName, nil
}

// Password implements terminal.SharedHosts. Like the owner's own saved
// passwords it is used only for a caller who came over HTTPS.
func (h sharedHosts) Password(ctx context.Context, p principal.Principal, shareID, resourceID string) (string, error) {
	if !p.Secure {
		return "", fault.New(fault.HTTPSRequired, "")
	}
	grant, err := h.service.Use(ctx, p.UserID, shareID)
	if err != nil {
		return "", err
	}
	return savedPasswords{h.sys.vault}.assigned(ctx, grant.Owner, resourceID)
}

// Holds implements terminal.SharedHosts.
func (h sharedHosts) Holds(ctx context.Context, userID int64, shareID string) (ended, err error) {
	return h.service.Holds(ctx, userID, shareID)
}

// targetDigest identifies where a saved host leads: address, port and user
// of every hop and the proxy. The sign-in does not count, so that an owner
// can replace a key or password without sharing the host again.
func targetDigest(t client.Target) string {
	sum := sha256.New()
	for _, hop := range append([]client.Hop{t.Hop}, t.Jumps...) {
		_, _ = fmt.Fprintf(sum, "%q %d %q\n", hop.Host, hop.Port, hop.User)
	}
	if p := t.Proxy; p != nil {
		_, _ = fmt.Fprintf(sum, "proxy %q %d %q %t\n", p.Host, p.Port, p.Username, p.RemoteDNS)
	}
	return hex.EncodeToString(sum.Sum(nil))
}
