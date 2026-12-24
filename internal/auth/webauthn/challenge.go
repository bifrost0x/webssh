package webauthn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/store"
)

// Ceremony purposes; a challenge answers only the purpose it was issued
// for.
const (
	purposeRegister = "register"
	purposeLogin    = "login"
	purposeMFA      = "mfa_login"
	purposeStepUp   = "step_up"
)

// Limits of the challenge store.
const (
	ChallengeTTL   = 5 * time.Minute // webauthn_service.create_challenge
	challengeBytes = 64              // py_webauthn generate_challenge
	minBinding     = 16
	// maxChallenges bounds the stored challenges of all accounts; the
	// oldest is removed. Sign-ins without a user name are not stored here
	// (issueSignIn).
	maxChallenges = 10000
	// maxRegistrations bounds the open registrations of one account,
	// maxPerAccount all its open challenges.
	maxRegistrations = 5
	maxPerAccount    = 16
)

var (
	errChallenge = errors.New("webauthn: challenge is not available")
	// errNoBinding answers a ceremony request of a browser without the
	// binding cookie of the HTTP edge.
	errNoBinding = fault.New(fault.InvalidRequest, "Reload the page and try again")
)

type challenges struct {
	db   *store.DB
	ring *keyring.Ring
	now  func() time.Time
}

func bindingHash(binding string) []byte {
	sum := sha256.Sum256([]byte(binding))
	return sum[:]
}

func challengeAAD(purpose string, hash []byte) keyring.AAD {
	return keyring.AAD{Table: "webauthn_challenges", Column: "sealed_challenge", Row: purpose + "/" + hex.EncodeToString(hash)}
}

// issueSignIn creates the challenge of a sign-in without a user name. Anyone
// can ask for one, so it is held in memory under the per-source bounds of
// auth.Flights: many requests from one address remove only their own. It
// replaces an earlier one of the same binding.
func (s *Service) issueSignIn(binding, address string) ([]byte, error) {
	if len(binding) < minBinding {
		return nil, errNoBinding
	}
	challenge := make([]byte, challengeBytes)
	_, _ = rand.Read(challenge) // crypto/rand.Read never fails
	// The binding is the key too: a browser has one such sign-in.
	err := s.SignIns.Put(binding, address, auth.Flight{Purpose: auth.PurposeSignIn, State: binding, Nonce: string(challenge), IssuedAt: s.now()})
	return challenge, err
}

// consumeSignIn removes the challenge of issueSignIn and returns it, at
// most once and within auth.FlightTTL.
func (s *Service) consumeSignIn(binding string) ([]byte, error) {
	f, err := s.SignIns.Take(binding, binding)
	if err != nil {
		return nil, errChallenge
	}
	return []byte(f.Nonce), nil
}

// issue creates a challenge for purpose, bound to binding and to userID.
// It replaces an earlier challenge of the same purpose and
// binding.
func (c challenges) issue(ctx context.Context, purpose string, userID int64, binding string) ([]byte, error) {
	if len(binding) < minBinding {
		return nil, errNoBinding
	}
	challenge := make([]byte, challengeBytes)
	_, _ = rand.Read(challenge) // crypto/rand.Read never fails
	hash := bindingHash(binding)
	sealed, err := c.ring.Seal(keyring.WebAuthnChallenge, challengeAAD(purpose, hash), challenge)
	if err != nil {
		return nil, fmt.Errorf("webauthn: seal challenge: %w", err)
	}
	now := c.now()
	err = c.db.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE expires_at <= ? OR (purpose = ? AND binding_hash = ?)`,
			now.UnixMicro(), purpose, hash); err != nil {
			return err
		}
		if purpose == purposeRegister {
			if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE purpose = ? AND user_id = ? AND id <= (
				SELECT id FROM webauthn_challenges WHERE purpose = ? AND user_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
				purpose, userID, purpose, userID, maxRegistrations-1); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE user_id = ? AND id <= (
			SELECT id FROM webauthn_challenges WHERE user_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			userID, userID, maxPerAccount-1); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE id <= (
			SELECT id FROM webauthn_challenges ORDER BY id DESC LIMIT 1 OFFSET ?)`, maxChallenges-1); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO webauthn_challenges (purpose, binding_hash, user_id, sealed_challenge, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?)`, purpose, hash, userID, sealed, now.UnixMicro(), now.Add(ChallengeTTL).UnixMicro())
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: store challenge: %w", err)
	}
	return challenge, nil
}

// consume removes the challenge of purpose and binding and returns it. It
// succeeds at most once; an expired challenge, one of another account and
// one of another purpose or binding are not available. The removal
// commits before the caller verifies anything, so a failed answer uses
// the challenge up as well.
func (c challenges) consume(ctx context.Context, purpose string, userID int64, binding string) ([]byte, error) {
	if len(binding) < minBinding {
		return nil, errChallenge
	}
	hash := bindingHash(binding)
	var sealed []byte
	var expires int64
	err := c.db.Write(ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(ctx, `DELETE FROM webauthn_challenges WHERE purpose = ? AND binding_hash = ? AND user_id = ?
			RETURNING sealed_challenge, expires_at`, purpose, hash, userID).Scan(&sealed, &expires)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errChallenge
	}
	if err != nil {
		return nil, fmt.Errorf("webauthn: consume challenge: %w", err)
	}
	if expires <= c.now().UnixMicro() {
		return nil, fmt.Errorf("%w: expired", errChallenge)
	}
	challenge, err := c.ring.Open(keyring.WebAuthnChallenge, challengeAAD(purpose, hash), sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errChallenge, err)
	}
	return challenge, nil
}
