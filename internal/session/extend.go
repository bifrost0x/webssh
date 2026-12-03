package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/store"
)

// Extend moves the end of p's session to one account lifetime from now
// ("stay signed in", a deliberate click before the end). No session ends
// later than RememberLifetime after its sign-in, the longest lifetime a
// sign-in can ask for, so a session cannot be kept alive indefinitely.
// It returns the new end and whether it moved; a session that is gone,
// expired or no longer eligible is fault.AuthenticationNeeded.
func (s *Service) Extend(ctx context.Context, p principal.Principal) (time.Time, bool, error) {
	if !p.Valid() {
		return time.Time{}, false, errNotEligible
	}
	sess, epoch, err := s.load(ctx, `id = ?`, p.SessionID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return time.Time{}, false, errNotEligible
	case err != nil:
		return time.Time{}, false, storageErr(err)
	}
	if sess.UserID != p.UserID {
		return time.Time{}, false, errNotEligible
	}
	if _, err := s.verify(ctx, sess, epoch); err != nil {
		return time.Time{}, false, err
	}
	end := s.now().Add(s.lifetime(ctx, IssueRequest{UserID: sess.UserID, Remember: sess.Remember}))
	if limit := sess.AuthenticatedAt.Add(RememberLifetime); end.After(limit) {
		end = limit
	}
	if !end.After(sess.ExpiresAt) {
		return sess.ExpiresAt, false, nil
	}
	moved := false
	err = s.db.Write(ctx, func(tx *store.Tx) error {
		// Only a session that still ends where it was read moves: a
		// revocation or a parallel extension in between wins.
		res, err := tx.ExecContext(ctx, `UPDATE session_sessions SET expires_us = ? WHERE id = ? AND user_id = ? AND expires_us = ?`,
			end.UnixMicro(), sess.ID, sess.UserID, sess.ExpiresAt.UnixMicro())
		if err != nil {
			return fmt.Errorf("session: extend: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("session: extend: %w", err)
		}
		moved = n == 1
		return nil
	})
	if err != nil {
		return time.Time{}, false, storageErr(err)
	}
	if !moved {
		// Gone or moved by another request: report what is stored now.
		cur, err := s.SessionExpiry(ctx, p)
		return cur, false, err
	}
	return end, true, nil
}
