package backup

import (
	"testing"
	"time"
)

// A change made beside the server is lost when a restore is under way or
// finished after the database was opened; an earlier, failed or missing
// restore does not count.
func TestRestoreSince(t *testing.T) {
	dir := t.TempDir()
	write := func(id string, s RestoreState) {
		t.Helper()
		if err := writeJournal(dir, Journal{OperationID: id, State: s, Staged: stagedPrefix + id}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	since := RestoreSince(dir)
	if since() {
		t.Error("without a journal")
	}
	for s, want := range map[RestoreState]bool{RestorePreparing: true, RestoreInProgress: true, RestoreSucceeded: true,
		RestoreFailed: false, RestoreRollbackFailed: false} {
		write("op1", s)
		if since() != want {
			t.Errorf("%s: %v, want %v", s, !want, want)
		}
	}
	write("op1", RestoreSucceeded)
	if since = RestoreSince(dir); since() {
		t.Error("a restore that finished before counts")
	}
	write("op2", RestoreSucceeded)
	if !since() {
		t.Error("a later restore does not count")
	}
}
