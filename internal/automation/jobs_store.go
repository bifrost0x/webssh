package automation

import (
	"context"
	"errors"
	"fmt"

	"github.com/bifrost0x/webssh/internal/store"
)

// JobsSQL creates the tables of the detached steps (ADR 0012).
//
// automation_jobs holds every step that was handed to a job on a host and
// whose outcome WebSSH has not collected yet: the row is written before
// the start reaches the host and removed after the outcome is in the run
// record, so a restart of WebSSH finds every job it may have started. The
// endpoint is kept so a later collection only signs in to the host the
// run used.
//
// automation_self_hosts are the saved hosts a probe found to run this
// WebSSH; the review warns about them and a run starts them last.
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
	created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX automation_jobs_user ON automation_jobs (user_id);
CREATE TABLE automation_self_hosts (
	user_id INTEGER NOT NULL CHECK (user_id > 0),
	resource_id TEXT NOT NULL,
	detected_at INTEGER NOT NULL,
	PRIMARY KEY (user_id, resource_id)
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
}

func (s *Service) addJob(ctx context.Context, j jobRow) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.DB.Write(ctx, func(tx *store.Tx) error {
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
	return s.o.DB.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE automation_jobs SET mechanism = ? WHERE name = ?`, mechanism, name)
		return err
	})
}

func (s *Service) dropJob(ctx context.Context, name string) error {
	ctx = context.WithoutCancel(ctx)
	return s.o.DB.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM automation_jobs WHERE name = ?`, name)
		return err
	})
}

// openJobs lists the open jobs of every user, oldest first.
func (s *Service) openJobs(ctx context.Context) ([]jobRow, error) {
	var out []jobRow
	err := s.o.DB.Read(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT name, user_id, run_id, target, step, resource_id, host, port, username,
	mechanism, sudo, timeout, created_at FROM automation_jobs ORDER BY created_at, name`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var j jobRow
			if err := rows.Scan(&j.Name, &j.UserID, &j.RunID, &j.Target, &j.Step, &j.ResourceID, &j.Host, &j.Port, &j.Username,
				&j.Mechanism, &j.Sudo, &j.Timeout, &j.CreatedAt); err != nil {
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
	err := s.o.DB.Read(ctx, func(tx *store.Tx) error {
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
	return s.o.DB.Write(ctx, func(tx *store.Tx) error {
		if !self {
			_, err := tx.ExecContext(ctx, `DELETE FROM automation_self_hosts WHERE user_id = ? AND resource_id = ?`, userID, resourceID)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO automation_self_hosts (user_id, resource_id, detected_at) VALUES (?, ?, ?)
ON CONFLICT (user_id, resource_id) DO UPDATE SET detected_at = excluded.detected_at`, userID, resourceID, s.o.Now().Unix())
		return err
	})
}
