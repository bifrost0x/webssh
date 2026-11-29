package ldap

import (
	"context"
	"errors"

	"github.com/bifrost0x/webssh/internal/fault"
)

// Confirm checks an LDAP-managed account against the directory at once.
// It runs before every new session, session renewal and step-up grant
// that no directory bind of this request proved: a passkey or TOTP, a
// provider sign-in, a recent strong sign-in. Without it an account that
// the directory locked or removed would get a fresh session or grant
// until its next revalidation is due. An account without LDAP identity
// passes.
//
// A refusal (LDAP off, a required check, the entry gone, filtered out or
// with another stable ID) ends the account's access as a failed
// revalidation does and is fault.AuthenticationNeeded. A directory that
// gives no verdict refuses this request with fault.Unavailable and ends
// nothing else, as the LDAP password sign-in does; the revalidation
// handles the sessions that exist.
func (s *Service) Confirm(ctx context.Context, userID int64) error {
	st, found, err := s.standingOf(ctx, userID)
	if err != nil || !found {
		return err
	}
	switch {
	case !s.Enabled || s.Directory == nil:
		return s.refuse(ctx, userID, "disabled")
	case st.required:
		return s.refuse(ctx, userID, "pending_invalidation")
	}
	err = s.check(ctx, userID)
	switch {
	case err == nil:
		return nil
	case aborted(ctx, err):
		return fault.Wrap(fault.Unavailable, err, "")
	case errors.Is(err, ErrRejected):
		s.logger().WarnContext(ctx, "LDAP directory check rejected", "user", st.account.Username, "error", err)
		return s.refuse(ctx, userID, "revalidation")
	case errors.Is(err, ErrUnavailable):
		s.logger().WarnContext(ctx, "LDAP directory check unavailable", "user", st.account.Username, "error", err)
		return fault.Wrap(fault.Unavailable, err, messageOf(errUnavailable))
	}
	return fault.Wrap(fault.StorageError, err, "")
}
