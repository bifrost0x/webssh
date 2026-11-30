package automation

import (
	"context"
	"errors"
	"slices"

	"github.com/bifrost0x/webssh/internal/fault"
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
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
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

// facts returns the stored facts of the user's runs by run id.
func (s *Service) facts(ctx context.Context, userID int64) (map[string]map[stepKey]stepFact, error) {
	out := map[string]map[stepKey]stepFact{}
	err := s.o.Jobs.Read(ctx, func(tx *store.Tx) error {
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

// joinFacts adds the stored facts to the steps of stored records. A step
// whose record shows it never started keeps none: after the restore of an
// older database, the facts of a later state do not belong to it.
func joinFacts(r *Run, facts map[stepKey]stepFact) {
	for k, f := range facts {
		if k.target >= len(r.Targets) || k.step >= len(r.Targets[k.target].Steps) {
			continue
		}
		st := &r.Targets[k.target].Steps[k.step]
		if !st.Detailed || st.Status == StatusQueued || st.Status == StatusSkipped {
			continue
		}
		st.Execution, st.Recovered = f.execution, f.recovered
	}
}

// withFacts joins the facts into the stored records of runs, all but the
// one with id skip. When the facts cannot be read, the records are shown
// as 3.4.2 stored them.
func (s *Service) withFacts(ctx context.Context, userID int64, runs []Run, skip string) {
	all, err := s.facts(ctx, userID)
	if err != nil {
		s.o.Logger.Warn("automation: step facts not read", "user_id", userID, "error", err)
		return
	}
	for i := range runs {
		if f := all[runs[i].ID]; f != nil && runs[i].ID != skip {
			joinFacts(&runs[i], f)
		}
	}
}

// tidyJobs removes what the jobs database keeps for runs that left the
// history (deleted, trimmed, removed with their account, or replaced by
// a restore, also by a release that does not know this database) and the
// hosts found to run WebSSH of removed accounts. Open jobs are left to
// Reconcile, which ends them for removed accounts.
func (s *Service) tidyJobs(ctx context.Context) error {
	type ref struct {
		user int64
		run  string
	}
	var facts []ref
	var hostUsers []int64
	err := s.o.Jobs.Read(ctx, func(tx *store.Tx) error {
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
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		rows, err = tx.QueryContext(ctx, `SELECT DISTINCT user_id FROM automation_self_hosts ORDER BY user_id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var u int64
			if err := rows.Scan(&u); err != nil {
				_ = rows.Close()
				return err
			}
			hostUsers = append(hostUsers, u)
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
	var removed []int64
	for _, u := range hostUsers {
		if s.o.Accounts == nil {
			break
		}
		if _, err := s.o.Accounts.ScheduleAccount(ctx, u); fault.CodeOf(err) == fault.NotFound {
			removed = append(removed, u)
		}
	}
	if len(gone)+len(removed) == 0 {
		return nil
	}
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		for _, g := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM automation_step_facts WHERE user_id = ? AND run_id = ?`, g.user, g.run); err != nil {
				return err
			}
		}
		for _, u := range removed {
			if _, err := tx.ExecContext(ctx, `DELETE FROM automation_self_hosts WHERE user_id = ?`, u); err != nil {
				return err
			}
		}
		return nil
	})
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
