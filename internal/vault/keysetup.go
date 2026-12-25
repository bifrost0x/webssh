package vault

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/pystr"
	"github.com/bifrost0x/webssh/internal/store"
)

// legacyKeyBits is the RSA size for servers that do not know Ed25519.
const legacyKeyBits = 3072

// Generate stores a new key pair like an upload of it: after a step-up for
// key.upload, within the same limits. A name that is taken gets a number.
// legacy makes an RSA key, which old servers know, instead of Ed25519.
func (s *Service) Generate(ctx context.Context, name string, legacy bool, grant string) (Summary, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return Summary{}, err
	}
	var private crypto.PrivateKey
	if legacy {
		private, err = rsa.GenerateKey(rand.Reader, legacyKeyBits)
	} else {
		_, private, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		return Summary{}, fmt.Errorf("vault: generate key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return Summary{}, fmt.Errorf("vault: encode key: %w", err)
	}
	if name, err = s.freeName(ctx, p.UserID, name); err != nil {
		return Summary{}, err
	}
	return s.Upload(ctx, Upload{Name: name, Content: string(pem.EncodeToMemory(block)), Grant: grant})
}

// freeName is name, or name with the first number that makes it unique.
func (s *Service) freeName(ctx context.Context, userID int64, name string) (string, error) {
	runes := []rune(pystr.Strip(name))
	if len(runes) == 0 {
		runes = []rune("SSH")
	}
	free := ""
	err := s.db.Read(ctx, func(tx *store.Tx) error {
		for n := 1; ; n++ {
			suffix := ""
			if n > 1 {
				suffix = fmt.Sprintf(" %d", n)
			}
			free = string(runes[:min(len(runes), MaxNameRunes-len(suffix))]) + suffix
			err := checkKeyName(ctx, tx, userID, "", free)
			// The number of keys is limited, so a free name comes up.
			if !errors.Is(err, errKeyName) {
				return err
			}
		}
	})
	if err != nil {
		return "", storage(err)
	}
	return free, nil
}

// Usable returns the caller's key when WebSSH can sign in with it.
func (s *Service) Usable(ctx context.Context, id string) (Summary, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return Summary{}, err
	}
	r, err := s.usableRow(ctx, p.UserID, id)
	if err != nil {
		return Summary{}, err
	}
	return s.summary(r), nil
}

// Discard deletes a key that Generate made moments ago and nothing uses.
// It asks for no step-up: the caller undoes its own work with it.
func (s *Service) Discard(ctx context.Context, id string) error {
	p, err := principal.Require(ctx)
	if err != nil {
		return err
	}
	if err := s.db.Write(ctx, func(tx *store.Tx) error { return deleteRow(ctx, tx, p.UserID, id) }); err != nil {
		return storage(err)
	}
	if s.audit != nil {
		s.audit.KeyDelete(p.Username, id, p.AuditIP())
	}
	return nil
}

// ReleaseTx ends the assignment of the saved password of a resource, for a
// host that does not sign in with a password any more. It returns the id
// of the password when no other resource uses it.
func ReleaseTx(ctx context.Context, tx *store.Tx, userID int64, resourceID string) (unused string, err error) {
	var id string
	err = tx.QueryRowContext(ctx, `DELETE FROM vault_credential_assignments WHERE user_id = ? AND resource_id = ? RETURNING credential_id`,
		userID, resourceID).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fault.Wrap(fault.StorageError, fmt.Errorf("vault: release password: %w", err), "")
	}
	var uses int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_credential_assignments WHERE user_id = ? AND credential_id = ?`,
		userID, id).Scan(&uses); err != nil {
		return "", fault.Wrap(fault.StorageError, fmt.Errorf("vault: release password: %w", err), "")
	}
	if uses > 0 {
		return "", nil
	}
	return id, nil
}
