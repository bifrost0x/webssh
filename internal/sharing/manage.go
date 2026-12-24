package sharing

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"slices"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// list describes the shares match selects, oldest first.
func (s *Service) list(ctx context.Context, match func(owner int64, sh share) bool) ([]Share, error) {
	stored, err := s.Store.HostShares(ctx)
	if err != nil {
		return nil, err
	}
	out := []Share{}
	for owner, raw := range stored {
		shares, err := decode(raw)
		if err != nil {
			return nil, err
		}
		for _, sh := range shares {
			if !match(owner, sh) {
				continue
			}
			d, err := s.describe(ctx, owner, sh)
			if err != nil {
				return nil, err
			}
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Share) int {
		return cmp.Or(cmp.Compare(a.CreatedAt, b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// Given lists what userID shares.
func (s *Service) Given(ctx context.Context, userID int64) ([]Share, error) {
	return s.list(ctx, func(owner int64, _ share) bool { return owner == userID })
}

// Received lists what is shared with userID, without the ids of the
// owners' hosts. A changed host shows nothing of its new target.
func (s *Service) Received(ctx context.Context, userID int64) ([]Share, error) {
	all, err := s.list(ctx, func(_ int64, sh share) bool { return sh.UserID == userID })
	if err != nil {
		return nil, err
	}
	out := []Share{}
	for _, sh := range all {
		switch sh.State {
		case StateActive:
		case StateChanged:
			sh.Address, sh.Port, sh.Username = "", 0, ""
		default:
			continue
		}
		sh.HostID = ""
		out = append(out, sh)
	}
	return out, nil
}

// All lists every share for the administration.
func (s *Service) All(ctx context.Context) ([]Share, error) {
	all, err := s.list(ctx, func(int64, share) bool { return true })
	for i := range all {
		all[i].HostID = ""
	}
	return all, err
}

// CheckGive refuses what Give would, before a confirmation is spent on it.
func (s *Service) CheckGive(ctx context.Context, p principal.Principal, hostID, username string, days int) error {
	_, _, err := s.prepare(ctx, p, hostID, username, days)
	return err
}

func (s *Service) prepare(ctx context.Context, p principal.Principal, hostID, username string, days int) (Host, Account, error) {
	if err := s.enabled(ctx); err != nil {
		return Host{}, Account{}, err
	}
	if days < 0 || days > maxDays {
		return Host{}, Account{}, errDays
	}
	h, err := s.Hosts.Host(ctx, p.UserID, hostID)
	if err != nil {
		return Host{}, Account{}, err
	}
	to, err := s.Accounts.ByName(ctx, username)
	if err != nil && !fault.Is(err, fault.NotFound) {
		return Host{}, Account{}, err
	}
	if err != nil || !to.Usable || to.ID == p.UserID {
		return Host{}, Account{}, errRecipient
	}
	return h, to, s.Hosts.CheckShareable(ctx, p.UserID, hostID)
}

// Give shares hostID of p with the account username for days; zero days
// have no end. A share of the same host with the same account that no
// longer holds is replaced, and shares of hosts p deleted are removed: p no
// longer sees them, but they would count.
func (s *Service) Give(ctx context.Context, p principal.Principal, hostID, username string, days int) (Share, error) {
	h, to, err := s.prepare(ctx, p, hostID, username, days)
	if err != nil {
		return Share{}, err
	}
	gone, err := s.goneHosts(ctx, p.UserID)
	if err != nil {
		return Share{}, err
	}
	now := s.now()
	sh := share{ID: newID(), HostID: hostID, UserID: to.ID, Target: h.Target, CreatedAt: now.Unix()}
	if days > 0 {
		sh.ExpiresAt = now.AddDate(0, 0, days).Unix()
	}
	err = s.change(ctx, p.UserID, func(all []share) ([]share, error) {
		kept := all[:0]
		for _, old := range all {
			if gone[old.HostID] {
				continue
			}
			if old.HostID == hostID && old.UserID == to.ID {
				if old.Target == h.Target && (old.ExpiresAt == 0 || old.ExpiresAt > now.Unix()) {
					return nil, errDuplicate
				}
				continue
			}
			kept = append(kept, old)
		}
		if len(kept) >= maxShares {
			return nil, errTooMany
		}
		return append(kept, sh), nil
	})
	if err != nil {
		return Share{}, err
	}
	s.Audit.Security("HOST_SHARED", "user", p.Username, "user_id", p.UserID, "ip_address", p.AuditIP(), "share_id", sh.ID,
		"recipient", to.Username, "recipient_id", to.ID, "host", h.Address, "port", h.Port, "ssh_user", h.Username, "days", days)
	return s.describe(ctx, p.UserID, sh)
}

// goneHosts returns the shared hosts owner no longer has.
func (s *Service) goneHosts(ctx context.Context, owner int64) (map[string]bool, error) {
	stored, err := s.Store.HostShares(ctx)
	if err != nil {
		return nil, err
	}
	shares, err := decode(stored[owner])
	if err != nil {
		return nil, err
	}
	gone := map[string]bool{}
	for _, sh := range shares {
		if _, err := s.Hosts.Host(ctx, owner, sh.HostID); fault.Is(err, fault.NotFound) {
			gone[sh.HostID] = true
		}
	}
	return gone, nil
}

func (s *Service) change(ctx context.Context, owner int64, edit func([]share) ([]share, error)) error {
	return s.Store.ChangeHostShares(ctx, owner, func(raw jsontext.Value) (jsontext.Value, error) {
		all, err := decode(raw)
		if err != nil {
			return nil, err
		}
		next, err := edit(all)
		if err != nil {
			return nil, err
		}
		if next == nil {
			next = []share{}
		}
		return json.Marshal(next)
	})
}

// End removes a share: the one who gave it, the one who received it and,
// with admin, an administrator may. It works while sharing is off.
func (s *Service) End(ctx context.Context, p principal.Principal, shareID string, admin bool) error {
	owner, sh, err := s.find(ctx, shareID)
	if err != nil {
		return err
	}
	if owner != p.UserID && sh.UserID != p.UserID && (!admin || !p.IsAdmin) {
		return errMissing
	}
	err = s.change(ctx, owner, func(all []share) ([]share, error) {
		i := slices.IndexFunc(all, func(have share) bool { return have.ID == shareID })
		if i < 0 {
			return nil, errMissing
		}
		return slices.Delete(all, i, i+1), nil
	})
	if err != nil {
		return err
	}
	s.Audit.Security("HOST_SHARE_ENDED", "user", p.Username, "user_id", p.UserID, "ip_address", p.AuditIP(),
		"share_id", shareID, "owner_id", owner, "recipient_id", sh.UserID)
	if s.Changed != nil {
		s.Changed(ctx)
	}
	return nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return hex.EncodeToString(b)
}
