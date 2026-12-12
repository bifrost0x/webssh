package vault

import (
	"context"

	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/store"
)

// Summary is the key as the page sees it; it never holds key material.
type Summary struct {
	ID         string
	Name       string
	KeyType    string
	UploadedAt string
	Usable     bool
	// Fingerprint (SHA256:…) and AuthorizedKey (the public key as one
	// authorized_keys line) are those stored with a usable key.
	Fingerprint   string
	AuthorizedKey string
}

// List returns the caller's keys in their stored order. A key is usable
// when WebSSH can load it and its sealed value opens.
func (s *Service) List(ctx context.Context) ([]Summary, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	var rows []keyRow
	if err := s.db.Read(ctx, func(tx *store.Tx) error {
		rows, err = listRows(ctx, tx, p.UserID)
		return err
	}); err != nil {
		return nil, storage(err)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		out = append(out, s.summary(r))
	}
	return out, nil
}

func (s *Service) summary(r keyRow) Summary {
	usable := false
	if r.State == stateUsable {
		if plain, err := s.sealer.Open(keyring.SSHKey, aad(r.UserID, r.ID), r.Sealed); err == nil {
			clear(plain)
			usable = true
		}
	}
	return withPublicKey(Summary{ID: r.ID, Name: r.Name, KeyType: r.KeyType, UploadedAt: r.UploadedAt, Usable: usable}, r)
}

// withPublicKey adds the stored public key of a usable key.
func withPublicKey(out Summary, r keyRow) Summary {
	if out.Usable {
		out.Fingerprint, out.AuthorizedKey = r.Fingerprint, r.PublicKey
	}
	return out
}
