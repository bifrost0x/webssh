package hosts

import (
	"context"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pystr"
	"github.com/bifrost0x/webssh/internal/store"
)

// SignIn is how a saved host signs in, and where.
type SignIn struct {
	Name     string
	AuthType string
	// Endpoint is equal for two states of a host with the same address,
	// port, user and route.
	Endpoint string
}

// SignIn returns the sign-in of a saved host of owner.
func (s *Service) SignIn(ctx context.Context, owner int64, id string) (SignIn, error) {
	var out SignIn
	err := s.DB.Read(ctx, func(tx *store.Tx) error {
		profiles, err := load(ctx, tx, profileTable, owner)
		if err != nil {
			return err
		}
		index := find(profiles, id)
		if index < 0 {
			return errProfileNotFound
		}
		out = signInOf(&profiles[index])
		return nil
	})
	return out, classify(err, "Failed to load profiles")
}

func signInOf(r *record) SignIn {
	return SignIn{Name: r.text("name"), AuthType: r.text("auth_type"), Endpoint: endpointOf(r)}
}

// UseKey changes a saved host from password to key sign-in, provided it
// still signs in with a password at the same endpoint. Everything else of
// the host stays. then runs in the same transaction.
func (s *Service) UseKey(ctx context.Context, owner int64, id, endpoint, keyID string, then Stored) error {
	if err := s.checkKey(ctx, owner, keyID); err != nil {
		return err
	}
	err := s.DB.Write(ctx, func(tx *store.Tx) error {
		all, err := loadStores(ctx, tx, owner)
		if err != nil {
			return err
		}
		profiles := cloneRecords(all["profiles"])
		index := find(profiles, id)
		if index < 0 {
			return errProfileNotFound
		}
		previous := profiles[index]
		if now := signInOf(&previous); now.AuthType != "password" || now.Endpoint != endpoint {
			return fault.Refused(fault.PreconditionFailed, "key_setup_host_changed", "This host was changed in the meantime. Start again.")
		}
		r := previous.clone()
		r.set("auth_type", jsonString("key"))
		r.set("key_id", jsonString(keyID))
		r.set("updated_at", jsonString(pystr.IsoformatUTC(s.now())))
		if err := checkBudgets(&r, &previous, profileBudgets, true); err != nil {
			return err
		}
		profiles[index] = r
		if _, _, err := s.writeStore(ctx, tx, owner, profileKind, all, profiles); err != nil {
			return err
		}
		return runStored(ctx, tx, then, r)
	})
	return classify(err, "Failed to save profile")
}
