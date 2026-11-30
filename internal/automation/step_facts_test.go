package automation

import (
	"encoding/json/jsontext"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
)

func storedDocuments(t *testing.T, s *Service) []string {
	t.Helper()
	var docs []string
	if err := s.o.DB.Read(t.Context(), func(tx *store.Tx) error {
		rows, err := tx.QueryContext(t.Context(), `SELECT document FROM automation_runs WHERE user_id = ?`, owner)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				return err
			}
			docs = append(docs, d)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	return docs
}

func factCount(t *testing.T, s *Service) int {
	t.Helper()
	var n int
	if err := s.o.Jobs.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM automation_step_facts`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// A detached step's execution is shown with the run, but the stored
// record is one 3.4.2 reads; deleting the run removes the facts.
func TestStepFactsStayOutOfTheStoredRecord(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := finished(t, s, startRun(t, s, runbookJSON("Plain", true, "echo ok"), "h1").ID, 30*time.Second)
	if r.Targets[0].Steps[0].Execution == "" {
		t.Fatalf("run without execution: %+v", r.Targets[0].Steps[0])
	}
	got, err := s.Run(t.Context(), owner, r.ID)
	if err != nil || got.Targets[0].Steps[0].Execution != r.Targets[0].Steps[0].Execution {
		t.Fatalf("stored run lost its execution: %+v %v", got, err)
	}
	for _, d := range storedDocuments(t, s) {
		if strings.Contains(d, `"execution"`) || strings.Contains(d, `"recovered"`) {
			t.Fatalf("stored record carries members of 3.4.3: %s", d)
		}
		if _, err := ParseRun(jsontext.Value(d)); err != nil {
			t.Fatalf("stored record not readable as 3.4.2 reads it: %v", err)
		}
	}
	if factCount(t, s) != 1 {
		t.Fatalf("facts: %d", factCount(t, s))
	}
	if _, err := s.DeleteRuns(t.Context(), owner, []string{r.ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.tidyJobs(t.Context()); err != nil {
		t.Fatal(err)
	}
	if factCount(t, s) != 0 {
		t.Fatal("facts of a deleted run kept")
	}
}

// Facts of a step that the stored record shows as not started (a restore
// of an older database) are not joined.
func TestJoinFactsSkipsStepsThatNeverStarted(t *testing.T) {
	t.Parallel()
	r := Run{Targets: []Target{{Steps: []StepResult{
		{Status: StatusSucceeded, Detailed: true}, {Status: StatusQueued, Detailed: true}, {Status: StatusSkipped, Detailed: true}}}}}
	joinFacts(&r, map[stepKey]stepFact{{0, 0}: {"setsid", true}, {0, 1}: {"setsid", false}, {0, 2}: {"systemd", false}, {1, 0}: {"setsid", false}})
	st := r.Targets[0].Steps
	if st[0].Execution != "setsid" || !st[0].Recovered || st[1].Execution != "" || st[2].Execution != "" {
		t.Fatalf("joined: %+v", st)
	}
}
