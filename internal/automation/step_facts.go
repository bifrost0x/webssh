package automation

import (
	"context"
	"errors"
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// stepKey names one step of a run: target and step index.
type stepKey struct{ target, step int }

// stepFact is what a step carries beyond the record of 3.4.2.
type stepFact struct {
	execution string
	recovered bool
}

// storeFacts replaces the facts of the steps of r in the jobs database.
// It runs after the record was stored, so a fact never names a run that
// is not in the history yet (tidyJobs relies on it).
func (s *Service) storeFacts(ctx context.Context, userID int64, r *Run) error {
	ctx = context.WithoutCancel(ctx)
	return s.jobsWrite(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM automation_step_facts WHERE user_id = ? AND run_id = ?`, userID, r.ID); err != nil {
			return err
		}
		for i, t := range r.Targets {
			for k, st := range t.Steps {
				if st.Execution == "" && !st.Recovered {
					continue
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO automation_step_facts (user_id, run_id, target, step, execution, recovered)
VALUES (?, ?, ?, ?, ?, ?)`, userID, r.ID, i, k, st.Execution, st.Recovered); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// storeStepFact sets the facts of one step.
func (s *Service) storeStepFact(ctx context.Context, userID int64, runID string, k stepKey, f stepFact) error {
	ctx = context.WithoutCancel(ctx)
	return s.jobsWrite(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO automation_step_facts (user_id, run_id, target, step, execution, recovered)
VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (user_id, run_id, target, step) DO UPDATE SET execution = excluded.execution,
	recovered = excluded.recovered`, userID, runID, k.target, k.step, f.execution, f.recovered)
		return err
	})
}

// facts returns the stored facts of the user's runs by run id.
func (s *Service) facts(ctx context.Context, userID int64) (map[string]map[stepKey]stepFact, error) {
	out := map[string]map[stepKey]stepFact{}
	err := s.jobsRead(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT run_id, target, step, execution, recovered FROM automation_step_facts WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var run string
			var k stepKey
			var f stepFact
			if err := rows.Scan(&run, &k.target, &k.step, &f.execution, &f.recovered); err != nil {
				_ = rows.Close()
				return err
			}
			if f.execution != "" && !slices.Contains(executions, f.execution) {
				continue
			}
			if out[run] == nil {
				out[run] = map[stepKey]stepFact{}
			}
			out[run][k] = f
		}
		return errors.Join(rows.Err(), rows.Close())
	})
	return out, err
}

// joinFacts adds the stored facts to the steps of a stored record, only
// where the record agrees with them: a step with an outcome (succeeded,
// failed, cancelled), and an unknown step only while its job is still
// open on the host (open) or when it ran in the session ("attached",
// which explains the unknown). A step that is queued, running or skipped
// in the record keeps none: after the restore of an older database, the
// facts of a later state do not belong to it.
func joinFacts(r *Run, facts map[stepKey]stepFact, open map[stepKey]bool) {
	for k, f := range facts {
		if k.target >= len(r.Targets) || k.step >= len(r.Targets[k.target].Steps) {
			continue
		}
		st := &r.Targets[k.target].Steps[k.step]
		switch {
		case !st.Detailed:
			continue
		case st.Status == StatusSucceeded, st.Status == StatusFailed, st.Status == StatusCancelled:
		case st.Status == StatusUnknown && (open[k] || f.execution == executionAttached):
		default:
			continue
		}
		st.Execution, st.Recovered = f.execution, f.recovered
	}
}

// openSteps returns the steps of the user's runs whose job is open, and
// the runs with an open job that no stop has been asked for: only those
// may still run on a host and can be stopped from Runs.
func (s *Service) openSteps(ctx context.Context, userID int64) (map[string]map[stepKey]bool, map[string]bool, error) {
	out, stoppable := map[string]map[stepKey]bool{}, map[string]bool{}
	err := s.jobsRead(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT run_id, target, step, cancel_requested FROM automation_jobs WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var run string
			var k stepKey
			var cancel bool
			if err := rows.Scan(&run, &k.target, &k.step, &cancel); err != nil {
				_ = rows.Close()
				return err
			}
			if out[run] == nil {
				out[run] = map[stepKey]bool{}
			}
			out[run][k] = true
			stoppable[run] = stoppable[run] || !cancel
		}
		return errors.Join(rows.Err(), rows.Close())
	})
	return out, stoppable, err
}

// withFacts joins the facts into the stored records of runs, all but the
// one with id skip. Without the jobs database, or when it cannot be
// read, the records are shown as 3.4.2 stored them.
func (s *Service) withFacts(ctx context.Context, userID int64, runs []Run, skip string) {
	if s.o.Jobs == nil {
		return
	}
	all, err := s.facts(ctx, userID)
	var open map[string]map[stepKey]bool
	var stoppable map[string]bool
	if err == nil {
		open, stoppable, err = s.openSteps(ctx, userID)
	}
	if err != nil {
		s.o.Logger.Warn("automation: step facts not read", "user_id", userID, "error", err)
		return
	}
	for i := range runs {
		if runs[i].ID == skip {
			continue
		}
		if f := all[runs[i].ID]; f != nil {
			joinFacts(&runs[i], f, open[runs[i].ID])
		}
		runs[i].Stoppable = stoppable[runs[i].ID]
		runs[i].Stopping = len(open[runs[i].ID]) > 0 && !runs[i].Stoppable
		for k := range open[runs[i].ID] {
			if k.target < len(runs[i].Targets) {
				t := &runs[i].Targets[k.target]
				t.Attention = s.blocks.reason(endpoint{userID, t.ID, t.Host, t.Port, t.Username})
			}
		}
	}
}

// tidyJobs removes what the jobs database keeps for runs that left the
// history (deleted, trimmed, removed with their account, or replaced by
// a restore, also by a release that does not know this database), then
// the findings of hosts that no longer count (tidySelfHosts). Open jobs
// are left to Reconcile.
func (s *Service) tidyJobs(ctx context.Context) error {
	if s.o.Jobs == nil {
		return nil
	}
	type ref struct {
		user int64
		run  string
	}
	var facts []ref
	err := s.jobsRead(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT user_id, run_id FROM automation_step_facts ORDER BY user_id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.user, &r.run); err != nil {
				_ = rows.Close()
				return err
			}
			facts = append(facts, r)
		}
		return errors.Join(rows.Err(), rows.Close())
	})
	if err != nil {
		return err
	}
	// The history is read after the facts: a fact is written only after
	// its run was stored, so a run missing now has left the history.
	runs := map[int64]map[string]bool{}
	var gone []ref
	for _, f := range facts {
		if runs[f.user] == nil {
			ids, err := s.runIDs(ctx, f.user)
			if err != nil {
				return err
			}
			runs[f.user] = ids
		}
		if !runs[f.user][f.run] {
			gone = append(gone, f)
		}
	}
	if len(gone) > 0 {
		err = s.jobsWrite(ctx, func(tx *store.Tx) error {
			for _, g := range gone {
				if _, err := tx.ExecContext(ctx, `DELETE FROM automation_step_facts WHERE user_id = ? AND run_id = ?`, g.user, g.run); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return s.tidySelfHosts(ctx)
}

// runIDs returns the ids of the user's stored runs.
func (s *Service) runIDs(ctx context.Context, userID int64) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.o.DB.Read(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM automation_runs WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			out[id] = true
		}
		return errors.Join(rows.Err(), rows.Close())
	})
	return out, err
}
