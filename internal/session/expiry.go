package session

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
)

// SessionExpiry returns when p's session ends (realtime.SessionExpiry).
// The end is fixed when the session is issued; a renewal issues a new
// session and revokes the old one.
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
