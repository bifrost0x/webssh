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

// ExtendWindow is how close to its end a session must be before Extend
// moves it. The browser offers "stay signed in" five minutes before the
// end; the extra half minute absorbs timer and transit delays.
const ExtendWindow = 5*time.Minute + 30*time.Second

// Extend moves the end of p's session to one account lifetime from now
// ("stay signed in", a deliberate click before the end). Only a session
// within ExtendWindow of its end moves, so a script cannot keep a sign-in
// open by calling it in a loop. No extended session ends later than
// ExtendLimit after its sign-in, so a session cannot be kept alive
// indefinitely. A remembered sign-in already runs for RememberLifetime
// and is never extended; its end stays as issued.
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
	now := s.now()
	if sess.Remember || sess.ExpiresAt.Sub(now) > ExtendWindow {
		return sess.ExpiresAt, false, nil
	}
	end := now.Add(s.lifetime(ctx, IssueRequest{UserID: sess.UserID}))
	if limit := sess.AuthenticatedAt.Add(ExtendLimit); end.After(limit) {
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
