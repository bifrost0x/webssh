package files

import "time"

// HoldOpenings reserves n bytes of user's share of the budget of image
// previews and editor opens, which must be free; release gives them back.
func (s *Service) HoldOpenings(user, n int64) (release func()) {
	if _, ok := s.openings.take(user, n); !ok {
		panic("files: openings budget not free")
	}
	return func() { s.openings.release(user, n) }
}

// OpeningsHeld returns the bytes user holds of that budget.
func (s *Service) OpeningsHeld(user int64) int64 { return s.openings.used(user) }

// OpeningsShare returns the per-user share of that budget.
func (s *Service) OpeningsShare() int64 { return s.openings.perUser }

// SetOpeningsWait replaces the longest wait for room in that budget.
func (s *Service) SetOpeningsWait(d time.Duration) { s.openings.wait = d }
