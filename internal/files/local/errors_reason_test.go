package local

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
)

// The refusals of a local directory carry a reason the page translates;
// their messages are English.
func TestLocalRefusalsCarryAReason(t *testing.T) {
	for want, err := range map[string]error{
		"local_checking":       errStillChecked,
		"local_unverified":     errUnverified,
		"local_mounts_changed": errMountsChanged,
		"local_reserved_name":  errReservedName,
		"local_hides_unread":   errHidesUnread,
		"local_uncheckable":    errUncheckable,
		"local_below_unread":   errBelowUnread,
	} {
		if got := fault.DetailsOf(err)["reason"]; got != want {
			t.Errorf("%v: reason %v, want %s", err, got, want)
		}
	}
}
