package automation

import (
	"context"
	"errors"
	"fmt"

	"github.com/bifrost0x/webssh/internal/store"
)

// JobsDatabaseName is the file of the jobs database below the Go
// directory of DATA_DIR, beside the main database.
const JobsDatabaseName = "automation-jobs.db"

// JobsSchema is the schema of the jobs database (ADR 0012), a database of
// its own: the main database keeps exactly the schema of 3.4.2, so 3.4.2
// starts on it after an image-only rollback, and its backups of that
// database restore. 3.4.2 never opens this file. The owner is
// "automation" on purpose: applied to the main database by mistake, the
// ledger refuses it instead of adding the tables there.
//
// automation_jobs holds every step that was handed to a job on a host and
// whose outcome WebSSH has not collected yet: the row is written before
// the start reaches the host and removed after the outcome is in the run
// record, so a restart of WebSSH finds every job it may have started. The
// endpoint is kept so a later collection only signs in to the host the
// run used. cancel_requested marks a job the user stopped whose end has
// not reached the host yet: the collection ends it first.
//
// automation_self_hosts are the saved hosts a probe found to run this
// WebSSH; the review warns about them and a run starts them last.
//
// automation_step_facts are the members of a step that the record of
// 3.4.2 has no place for (stepExtras): how it ran on the host and whether
// its outcome was collected after a restart. Rows of runs that left the
// history are removed by tidyJobs.
func JobsSchema() store.Schema {
	return store.Schema{Owner: "automation", Migrations: []store.Migration{{Version: 1, SQL: JobsSQL}}}
}

// JobsSQL creates the tables of the jobs database.
const JobsSQL = `CREATE TABLE automation_jobs (
	name TEXT NOT NULL PRIMARY KEY,
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	run_id TEXT NOT NULL,
	target INTEGER NOT NULL CHECK (target >= 0),
	step INTEGER NOT NULL CHECK (step >= 0),
	resource_id TEXT NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL,
	username TEXT NOT NULL,
	mechanism TEXT NOT NULL,
	sudo INTEGER NOT NULL CHECK (sudo IN (0, 1)),
	timeout INTEGER NOT NULL CHECK (timeout > 0),
	created_at INTEGER NOT NULL,
	cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK (cancel_requested IN (0, 1))
) STRICT;
CREATE INDEX automation_jobs_user ON automation_jobs (user_id);
CREATE TABLE automation_self_hosts (
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	resource_id TEXT NOT NULL,
	detected_at INTEGER NOT NULL,
	PRIMARY KEY (user_id, resource_id)
) STRICT;
CREATE TABLE automation_step_facts (
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	run_id TEXT NOT NULL,
	target INTEGER NOT NULL CHECK (target >= 0),
	step INTEGER NOT NULL CHECK (step >= 0),
	execution TEXT NOT NULL,
	recovered INTEGER NOT NULL CHECK (recovered IN (0, 1)),
	PRIMARY KEY (user_id, run_id, target, step)
) STRICT`

// jobRow is one detached step whose outcome is still open.
type jobRow struct {
	Name       string
	UserID     int64
	RunID      string
	Target     int
	Step       int
	ResourceID string
	Host       string
	Port       int64
	Username   string
	Mechanism  string
	Sudo       bool
	Timeout    int
	CreatedAt  int64
	// Cancel: the user stopped the job; it is ended before it is
	// collected.
	Cancel bool
}

func (s *Service) addJob(ctx context.Context, j jobRow) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO automation_jobs (name, user_id, run_id, target, step, resource_id, host, port,
	username, mechanism, sudo, timeout, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			j.Name, j.UserID, j.RunID, j.Target, j.Step, j.ResourceID, j.Host, j.Port, j.Username, j.Mechanism, j.Sudo, j.Timeout, j.CreatedAt)
		if err != nil {
			return fmt.Errorf("automation: store job: %w", err)
		}
		return nil
	})
}

func (s *Service) setJobMechanism(ctx context.Context, name, mechanism string) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE automation_jobs SET mechanism = ? WHERE name = ?`, mechanism, name)
		return err
	})
}

// requestCancel marks a job the user stopped before the end is sent to
// the host, so a cancel that does not reach it is completed later.
func (s *Service) requestCancel(ctx context.Context, name string) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE automation_jobs SET cancel_requested = 1 WHERE name = ?`, name)
		return err
	})
}

// requestRunCancel marks the open jobs of a run that no longer runs here
// (WebSSH restarted) as stopped by the user; it returns how many.
func (s *Service) requestRunCancel(ctx context.Context, userID int64, runID string) (int64, error) {
	var n int64
	err := s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE automation_jobs SET cancel_requested = 1 WHERE user_id = ? AND run_id = ?`, userID, runID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

func (s *Service) dropJob(ctx context.Context, name string) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM automation_jobs WHERE name = ?`, name)
		return err
	})
}

// openJobs lists the open jobs of every user, oldest first.
func (s *Service) openJobs(ctx context.Context) ([]jobRow, error) {
	var out []jobRow
	err := s.o.Jobs.Read(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT name, user_id, run_id, target, step, resource_id, host, port, username,
	mechanism, sudo, timeout, created_at, cancel_requested FROM automation_jobs ORDER BY created_at, name`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var j jobRow
			if err := rows.Scan(&j.Name, &j.UserID, &j.RunID, &j.Target, &j.Step, &j.ResourceID, &j.Host, &j.Port, &j.Username,
				&j.Mechanism, &j.Sudo, &j.Timeout, &j.CreatedAt, &j.Cancel); err != nil {
				_ = rows.Close()
				return err
			}
			out = append(out, j)
		}
		return errors.Join(rows.Err(), rows.Close())
	})
	return out, err
}

// selfHosts returns the saved hosts of the user a probe found to run
// this WebSSH.
func (s *Service) selfHosts(ctx context.Context, userID int64) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.o.Jobs.Read(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT resource_id FROM automation_self_hosts WHERE user_id = ?`, userID)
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

// markSelfHost records the outcome of the probe of a saved host.
func (s *Service) markSelfHost(ctx context.Context, userID int64, resourceID string, self bool) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.Jobs.Write(ctx, func(tx *store.Tx) error {
		if !self {
			_, err := tx.ExecContext(ctx, `DELETE FROM automation_self_hosts WHERE user_id = ? AND resource_id = ?`, userID, resourceID)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO automation_self_hosts (user_id, resource_id, detected_at) VALUES (?, ?, ?)
ON CONFLICT (user_id, resource_id) DO UPDATE SET detected_at = excluded.detected_at`, userID, resourceID, s.o.Now().Unix())
		return err
	})
}
