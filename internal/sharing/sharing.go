// Package sharing lets an account open a saved host of another account.
// A share names one host and one account. Its recipient gets a terminal and
// the files of that session as the saved user; the key or password stays
// with the owner and is never sent to the recipient.
//
// A share holds only while the installation allows sharing, the owner's
// account is usable, the time has not run out and the host still leads to
// the target it was shared for. Every use checks all of it again.
package sharing

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

const (
	// maxShares bounds the shares one account gives.
	maxShares = 100
	// maxDays bounds how long a share with an end lasts.
	maxDays = 365
)

// Refusals a user can act on. Everything else about a share that does not
// hold is not_found, so that a guessed id tells nothing.
var (
	errDisabled  = fault.Refused(fault.NotAvailable, "host_share_disabled", "Sharing hosts is turned off on this server.")
	errMissing   = fault.Refused(fault.NotFound, "host_share_missing", "This host is no longer shared with you.")
	errExpired   = fault.Refused(fault.NotFound, "host_share_expired", "The share of this host has expired. Ask its owner to share it again.")
	errChanged   = fault.Refused(fault.Conflict, "host_share_changed", "The owner changed this host. They have to share it again.")
	errRecipient = fault.Refused(fault.InvalidValue, "host_share_recipient", "There is no other active account with this name.")
	errDuplicate = fault.Refused(fault.Conflict, "host_share_duplicate", "This host is already shared with this account.")
	errTooMany   = fault.Refused(fault.QuotaExceeded, "host_share_limit", "You already share as many hosts as this server allows.")
	errDays      = fault.New(fault.InvalidValue, "days must be a whole number from 0 to 365")
)

// Host is a saved host as a share needs it.
type Host struct {
	Name, Address, Username string
	Port                    int
	// Target identifies where the host leads: address, port, user and
	// route. It changes with any of them.
	Target string
}

// Account is an account as a share needs it. Usable is false for a locked
// account and one that its directory no longer admits.
type Account struct {
	ID       int64
	Username string
	Usable   bool
}

// Store keeps the shares by the account that gave them (provided by
// internal/settings).
type Store interface {
	HostShares(ctx context.Context) (map[int64]jsontext.Value, error)
	ChangeHostShares(ctx context.Context, owner int64, change func(jsontext.Value) (jsontext.Value, error)) error
}

// Hosts reads the saved hosts of an account.
type Hosts interface {
	// Host is fault.NotFound for a host owner does not have.
	Host(ctx context.Context, owner int64, hostID string) (Host, error)
	// CheckShareable refuses a host that needs its owner to connect: a
	// password that is not saved, an SSH gateway, Tailscale SSH.
	CheckShareable(ctx context.Context, owner int64, hostID string) error
}

// Accounts looks accounts up; both fail with fault.NotFound for none.
type Accounts interface {
	ByID(ctx context.Context, id int64) (Account, error)
	ByName(ctx context.Context, username string) (Account, error)
}

// Auditor writes security events (provided by internal/audit).
type Auditor interface {
	Security(event string, kv ...any)
}

// Service gives, ends and checks shares. It is safe for concurrent use.
type Service struct {
	Store    Store
	Hosts    Hosts
	Accounts Accounts
	Audit    Auditor
	// Enabled is the switch of the administration.
	Enabled func(context.Context) (bool, error)
	// Changed runs after a share ended, to close the sessions opened with
	// it.
	Changed func(context.Context)
	Now     func() time.Time
}

// share is the stored form. Account ids are never reused.
type share struct {
	ID        string `json:"id"`
	HostID    string `json:"host_id"`
	UserID    int64  `json:"user_id"`
	Target    string `json:"target"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at,omitzero"`
}

// State says whether a share can be used.
type State string

// The states of a share.
const (
	StateActive  State = "active"
	StateExpired State = "expired"
	// StateChanged rests until the owner shares the changed host again.
	StateChanged State = "changed"
	// StateMissing is a share whose host or account is gone.
	StateMissing State = "missing"
)

// Share describes a share for the pages. HostID is empty for everyone but
// the owner.
type Share struct {
	ID        string `json:"id"`
	HostID    string `json:"host_id,omitzero"`
	Name      string `json:"name"`
	Address   string `json:"host"`
	Port      int    `json:"port"`
	Username  string `json:"username"`
	Owner     string `json:"owner"`
	Recipient string `json:"recipient"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at,omitzero"`
	State     State  `json:"state"`
}

// Grant is the right to open HostID of Owner now, as long as it leads to
// Target.
type Grant struct {
	Owner     int64
	OwnerName string
	HostID    string
	Target    string
}

// Changed is the refusal of a host that no longer leads to the target it
// was shared for.
func Changed() error { return errChanged }

// Missing is the refusal of a share that does not hold.
func Missing() error { return errMissing }

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func decode(raw jsontext.Value) ([]share, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []share
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fault.Wrap(fault.StorageError, err, "")
	}
	return out, nil
}

// enabled refuses with errDisabled while sharing is off.
func (s *Service) enabled(ctx context.Context) error {
	on, err := s.Enabled(ctx)
	if err != nil {
		return err
	}
	if !on {
		return errDisabled
	}
	return nil
}

// account is Accounts.ByID with a missing account as an unusable one.
func (s *Service) account(ctx context.Context, id int64) (Account, error) {
	a, err := s.Accounts.ByID(ctx, id)
	if fault.Is(err, fault.NotFound) {
		return Account{ID: id}, nil
	}
	return a, err
}

// describe reads the host and both accounts of sh, given by owner.
func (s *Service) describe(ctx context.Context, owner int64, sh share) (Share, error) {
	from, err := s.account(ctx, owner)
	if err != nil {
		return Share{}, err
	}
	to, err := s.account(ctx, sh.UserID)
	if err != nil {
		return Share{}, err
	}
	h, err := s.Hosts.Host(ctx, owner, sh.HostID)
	known := err == nil
	// A host that cannot be read as a target any more is a host that is
	// gone; only a storage error leaves the question open.
	if err != nil && isTransient(err) {
		return Share{}, err
	}
	out := Share{ID: sh.ID, HostID: sh.HostID, Name: h.Name, Address: h.Address, Port: h.Port, Username: h.Username,
		Owner: from.Username, Recipient: to.Username, CreatedAt: sh.CreatedAt, ExpiresAt: sh.ExpiresAt,
		State: StateActive}
	switch {
	case !known || !from.Usable || to.Username == "":
		out.State = StateMissing
	case sh.ExpiresAt != 0 && sh.ExpiresAt <= s.now().Unix():
		out.State = StateExpired
	case h.Target != sh.Target:
		out.State = StateChanged
	}
	return out, nil
}

func isTransient(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	code := fault.CodeOf(err)
	return code == fault.StorageError || code == fault.Unavailable || code == fault.Internal
}

func (s *Service) find(ctx context.Context, shareID string) (int64, share, error) {
	stored, err := s.Store.HostShares(ctx)
	if err != nil {
		return 0, share{}, err
	}
	for owner, raw := range stored {
		shares, err := decode(raw)
		if err != nil {
			return 0, share{}, err
		}
		for _, sh := range shares {
			if sh.ID == shareID {
				return owner, sh, nil
			}
		}
	}
	return 0, share{}, errMissing
}

// Use checks that recipient may open shareID now.
func (s *Service) Use(ctx context.Context, recipient int64, shareID string) (Grant, error) {
	if err := s.enabled(ctx); err != nil {
		return Grant{}, err
	}
	owner, sh, err := s.find(ctx, shareID)
	if err != nil {
		return Grant{}, err
	}
	if sh.UserID != recipient {
		return Grant{}, errMissing
	}
	d, err := s.describe(ctx, owner, sh)
	switch {
	case err != nil:
		return Grant{}, err
	case d.State == StateChanged:
		return Grant{}, errChanged
	case d.State == StateExpired:
		return Grant{}, errExpired
	case d.State != StateActive:
		return Grant{}, errMissing
	}
	return Grant{Owner: owner, OwnerName: d.Owner, HostID: sh.HostID, Target: sh.Target}, nil
}

// Holds reports whether a session opened with shareID may go on: ended is
// nil while it may, else the refusal. An err leaves that open: the caller
// asks again.
func (s *Service) Holds(ctx context.Context, recipient int64, shareID string) (ended, err error) {
	_, err = s.Use(ctx, recipient, shareID)
	if err != nil && isTransient(err) {
		return nil, err
	}
	return err, nil
}
