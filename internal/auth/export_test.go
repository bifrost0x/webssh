package auth

import "net/http"

// PendingUser returns the account of this browser's pending sign-in; a
// missing or expired one is fault.MFARestart.
func (f *Flow) PendingUser(r *http.Request) (int64, error) {
	p, err := f.pending().peek(r.Context(), f.binding(r))
	if err != nil {
		return 0, err
	}
	return p.UserID, nil
}
