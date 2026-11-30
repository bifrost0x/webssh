package automation

import (
	"context"

	"github.com/bifrost0x/webssh/internal/fault"
)

// incarnation returns the account's incarnation, "" without Accounts. A
// removed account is fault.NotFound.
func (s *Service) incarnation(ctx context.Context, userID int64) (string, error) {
	if s.o.Accounts == nil {
		return "", nil
	}
	acc, err := s.o.Accounts.ScheduleAccount(ctx, userID)
	return acc.Incarnation, err
}

// checkAccount applies the state of the account to its open jobs before a
// collection and returns those still to collect:
//
//   - a removed account: nobody signs in for it (its saved passwords went
//     with it); the jobs are given up and their directories age out on
//     the hosts;
//   - an account whose incarnation differs from the job's (removed, and
//     its id taken again): the job belongs to the earlier account; given
//     up the same way;
//   - a locked account: the job is ended on the host, as a stop by the
//     user would end it, and collected as cancelled. A lock is how an
//     administrator stops what an account does; work it started must not
//     go on until the next unlock.
func (s *Service) checkAccount(ctx context.Context, userID int64, open []jobRow) ([]jobRow, error) {
	if s.o.Accounts == nil || len(open) == 0 {
		return open, nil
	}
	acc, err := s.o.Accounts.ScheduleAccount(ctx, userID)
	switch {
	case fault.CodeOf(err) == fault.NotFound:
		s.abandon(ctx, open, "account")
		return nil, nil
	case err != nil:
		s.o.Logger.Warn("automation: account of an open job not read", "user_id", userID, "error", err)
		return open, err
	}
	var keep, other []jobRow
	for _, r := range open {
		if r.Incarnation != acc.Incarnation {
			other = append(other, r)
			continue
		}
		if acc.Locked && !r.Cancel {
			if err := s.requestCancel(ctx, r.Name); err != nil {
				s.o.Logger.Warn("automation: cancel of a job not recorded", "user_id", userID, "error", err)
				continue
			}
			r.Cancel = true
			s.audit("AUTOMATION_JOB_CANCEL_REQUESTED", "user_id", userID, "count", 1, "reason", "account_locked")
		}
		keep = append(keep, r)
	}
	s.abandon(ctx, other, "account_replaced")
	return keep, nil
}
