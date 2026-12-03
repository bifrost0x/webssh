package session

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
)

// SessionExpiry returns when p's session ends (realtime.SessionExpiry).
// The end is set when the session is issued and moves only through
// Extend ("stay signed in"), never past RememberLifetime after the
// sign-in; a renewal issues a new session and revokes the old one.
// Callers read it again rather than caching it.
func (s *Service) SessionExpiry(ctx context.Context, p principal.Principal) (time.Time, error) {
	if !p.Valid() {
		return time.Time{}, errNotEligible
	}
	sess, _, err := s.load(ctx, `id = ?`, p.SessionID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return time.Time{}, errNotEligible
	case err != nil:
		return time.Time{}, storageErr(err)
	}
	if sess.UserID != p.UserID {
		return time.Time{}, errNotEligible
	}
	return sess.ExpiresAt, nil
}
