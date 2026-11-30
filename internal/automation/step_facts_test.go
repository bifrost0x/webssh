package automation

import (
	"encoding/json/jsontext"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/pyjson"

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

// Facts are joined only where the record agrees: a step with an outcome,
// an unknown step whose job is open or that ran in the session.
func TestJoinFactsOnlyWhereTheRecordAgrees(t *testing.T) {
	t.Parallel()
	statuses := []string{StatusSucceeded, StatusQueued, StatusSkipped, StatusRunning, StatusUnknown, StatusUnknown, StatusUnknown}
	r := Run{Targets: []Target{{}}}
	for _, st := range statuses {
		r.Targets[0].Steps = append(r.Targets[0].Steps, StepResult{Status: st, Detailed: true})
	}
	facts := map[stepKey]stepFact{{1, 0}: {"setsid", false}}
	for k := range statuses {
		facts[stepKey{0, k}] = stepFact{"setsid", true}
	}
	facts[stepKey{0, 6}] = stepFact{executionAttached, false}
	joinFacts(&r, facts, map[stepKey]bool{{0, 5}: true})
	want := []string{"setsid", "", "", "", "", "setsid", executionAttached}
	for k, st := range r.Targets[0].Steps {
		if st.Execution != want[k] {
			t.Errorf("step %d (%s): execution %q, want %q", k, statuses[k], st.Execution, want[k])
		}
	}
}

type auditLog struct {
	mu     sync.Mutex
	events []string
}

func (a *auditLog) Security(event string, _ ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
}

func (a *auditLog) has(event string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Contains(a.events, event)
}

// A job whose run left the history (a release before 3.4.3 deleted it)
// is collected and removed; the outcome is audited, not dropped silently.
func TestCollectedStepWithoutRunIsAudited(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := stopWithJob(t, hw, s1, "sleep 1")
	if err := s1.o.DB.Write(t.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM automation_runs WHERE id = ?`, r.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	log := &auditLog{}
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Audit = log })
	reconcileAll(t, s2)
	if !log.has("AUTOMATION_STEP_COLLECTED_WITHOUT_RUN") || openJobCount(t, s2) != 0 || len(hw.jobDirs("h1.test")) != 0 {
		t.Fatalf("collection without a run: %v, open %d", log.events, openJobCount(t, s2))
	}
}

// Without the jobs database the service starts, steps run in the SSH
// session and nothing is kept for them.
func TestWithoutJobsDatabaseStepsRunInTheSession(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Jobs = nil })
	r := finished(t, s, startRun(t, s, runbookJSON("Plain", true, "echo ok"), "h1").ID, 30*time.Second)
	if st := r.Targets[0].Steps[0]; st.Status != StatusSucceeded || st.Execution != "" && st.Execution != executionAttached {
		t.Fatalf("step without the jobs database: %+v", st)
	}
	if len(hw.jobDirs("h1.test")) != 0 || s.Reconcile(t.Context()) != 0 || s.tidyJobs(t.Context()) != nil {
		t.Fatal("jobs without the jobs database")
	}
	if _, err := s.History(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
}

// A probe finding counts while it is fresh and newer than a save of the
// host with the mark off; the mark on always counts.
func TestSelfHostPrecedence(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	page := func(mark string) hop {
		m := []pyjson.Member{{Name: "updated_at", Value: pyjson.String("2026-11-30T11:00:00+00:00")}}
		if mark != "" {
			m = append(m, pyjson.Member{Name: "runs_webssh", Value: jsontext.Value(mark)})
		}
		return hop{ResourceID: "h", Page: m}
	}
	older, newer := map[string]time.Time{"h": now.Add(-2 * time.Hour)}, map[string]time.Time{"h": now}
	for _, c := range []struct {
		mark  string
		found map[string]time.Time
		want  bool
	}{{"true", nil, true}, {"", nil, false}, {"", older, true}, {"false", older, false}, {"false", newer, true}} {
		if got := selfHost(c.found, page(c.mark)); got != c.want {
			t.Errorf("mark %q, found %v: %v, want %v", c.mark, c.found, got, c.want)
		}
	}
}

// Findings of removed hosts, of an earlier incarnation of the account and
// stale ones are removed.
func TestTidySelfHosts(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 2)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	now := s.o.Now().Unix()
	if err := s.o.Jobs.Write(t.Context(), func(tx *store.Tx) error {
		for _, r := range []struct {
			id, inc string
			at      int64
		}{{"h1", "", now}, {"gone", "", now}, {"h2", "", now - 8*24*3600}, {"h1x", "earlier", now}} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO automation_self_hosts (user_id, resource_id, detected_at, incarnation)
VALUES (?, ?, ?, ?)`, owner, r.id, r.at, r.inc); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.tidyJobs(t.Context()); err != nil {
		t.Fatal(err)
	}
	found, err := s.selfHosts(t.Context(), owner)
	if err != nil || len(found) != 1 || found["h1"].IsZero() {
		t.Fatalf("after tidying: %v %v", found, err)
	}
	var n int
	_ = s.o.Jobs.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM automation_self_hosts`).Scan(&n)
	})
	if n != 1 {
		t.Fatalf("%d rows left", n)
	}
}

// Facts of a step that the stored record shows as not started (a restore
// of an older database) are not joined.
func TestJoinFactsSkipsStepsThatNeverStarted(t *testing.T) {
	t.Parallel()
	r := Run{Targets: []Target{{Steps: []StepResult{
		{Status: StatusSucceeded, Detailed: true}, {Status: StatusQueued, Detailed: true}, {Status: StatusSkipped, Detailed: true}}}}}
	joinFacts(&r, map[stepKey]stepFact{{0, 0}: {"setsid", true}, {0, 1}: {"setsid", false}, {0, 2}: {"systemd", false}, {1, 0}: {"setsid", false}}, nil)
	st := r.Targets[0].Steps
	if st[0].Execution != "setsid" || !st[0].Recovered || st[1].Execution != "" || st[2].Execution != "" {
		t.Fatalf("joined: %+v", st)
	}
}
