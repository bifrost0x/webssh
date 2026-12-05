package main

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/files/local"
)

// Each state of a source that cannot be used has its own remedy in the
// start log.
func TestLocalRemedyForEveryUnusableState(t *testing.T) {
	fallback := localRemedy(local.StateError)
	seen := map[string]bool{}
	for _, st := range []local.State{local.StateMissing, local.StateNoAccess, local.StateMarkerMissing, local.StateBlocked, local.StateNotResponding} {
		r := localRemedy(st)
		if r == fallback || seen[r] {
			t.Fatalf("%s: remedy %q", st, r)
		}
		seen[r] = true
	}
}
