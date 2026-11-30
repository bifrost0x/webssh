package automation

import (
	"context"
	"errors"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/vault"
)

// Bounds of the collection after a restart.
const (
	// recoverWait is how long one pass waits on a job that still runs.
	recoverWait = 30 * time.Second
	// recoverFor is how long after its start WebSSH tries to collect a
	// job before it gives up and leaves the run unknown.
	recoverFor = 24 * time.Hour
)

// Reconcile collects the jobs whose outcome is still open: steps of runs
// that a restart of WebSSH or a lost connection interrupted. It signs in
// to the host the run used, with the saved host as it is now and only
// while it still has the endpoint of the run and the account is neither
// locked nor removed, ends a job the user stopped, waits a bounded time
// for a job that still runs, writes the outcome into the run record
// marked as recovered and removes the job from the host. It returns the
// number of jobs still open. Call it after the start and then
// periodically.
//
// A collection takes one background job and one SSH session of the
// user's quota while it is connected; while the user's own runs hold
// them all, it waits for the next pass.
func (s *Service) Reconcile(ctx context.Context) int {
	if err := s.tidyJobs(ctx); err != nil {
		s.o.Logger.Warn("automation: jobs database not tidied", "error", err)
	}
	rows, err := s.openJobs(ctx)
	if err != nil {
		s.o.Logger.Warn("automation: open jobs not read", "error", err)
		return 0
	}
	pending := 0
	for len(rows) > 0 && ctx.Err() == nil {
		first := rows[0]
		var group, rest []jobRow
		for _, r := range rows {
			// One connection per endpoint: rows of a saved host whose
			// endpoint changed between runs stay apart.
			if r.UserID == first.UserID && r.ResourceID == first.ResourceID && r.Host == first.Host &&
				r.Port == first.Port && r.Username == first.Username {
				group = append(group, r)
			} else {
				rest = append(rest, r)
			}
		}
		rows = rest
		pending += s.reconcileHost(ctx, group)
	}
	return pending
}

func (s *Service) liveRun(userID int64, runID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.active[userID]
	return a != nil && a.record.ID == runID
}

// reconcileHost collects the open jobs of one endpoint of one saved host
// of one user. Jobs older than recoverFor are given up: their directory
// is removed from the host when a connection is made, their row in any
// case.
func (s *Service) reconcileHost(ctx context.Context, rows []jobRow) int {
	userID, now := rows[0].UserID, s.o.Now()
	var open, stale []jobRow
	for _, r := range rows {
		switch {
		case s.liveRun(r.UserID, r.RunID):
		case now.Sub(time.Unix(r.CreatedAt, 0)) > recoverFor:
			stale = append(stale, r)
		default:
			open = append(open, r)
		}
	}
	if len(open)+len(stale) == 0 {
		return 0
	}
	defer s.abandon(ctx, stale, "expired")
	if gone, err := s.accountGone(ctx, userID); err != nil {
		return len(open)
	} else if gone {
		// Nobody signs in for a locked or removed account.
		s.abandon(ctx, open, "account")
		return 0
	}
	if s.enabledSwitch(ctx) != nil {
		return len(open)
	}
	conn, secrets, err := s.recoverConn(ctx, rows[0])
	if err != nil {
		s.o.Logger.Info("automation: open job not collected yet", "user_id", userID, "error", err)
		return len(open)
	}
	defer func() {
		_ = conn.Close()
		for i := range secrets {
			secrets[i] = ""
		}
	}()
	for _, r := range stale {
		if rm, err := remotecmd.JobRemove(r.Name); err == nil {
			_, _ = remotecmd.Run(ctx, conn, rm)
		}
	}
	left := 0
	for _, r := range open {
		if !s.recoverJob(ctx, conn, r, secrets) {
			left++
		}
	}
	return left
}

// abandon drops the rows of jobs WebSSH no longer collects.
func (s *Service) abandon(ctx context.Context, rows []jobRow, reason string) {
	for _, r := range rows {
		if err := s.dropJob(ctx, r.Name); err != nil {
			s.o.Logger.Warn("automation: job record not removed", "user_id", r.UserID, "error", err)
			continue
		}
		s.audit("AUTOMATION_JOB_ABANDONED", "user_id", r.UserID, "reason", reason)
	}
}

// accountGone reports whether the account was removed or locked. Without
// Accounts every account counts as present.
func (s *Service) accountGone(ctx context.Context, userID int64) (bool, error) {
	if s.o.Accounts == nil {
		return false, nil
	}
	acc, err := s.o.Accounts.ScheduleAccount(ctx, userID)
	switch {
	case fault.CodeOf(err) == fault.NotFound:
		return true, nil
	case err != nil:
		s.o.Logger.Warn("automation: account of an open job not read", "user_id", userID, "error", err)
		return false, err
	}
	return acc.Locked, nil
}

// recoverConn signs in to the saved host of a job as it is stored now,
// provided it still has the endpoint the run used.
func (s *Service) recoverConn(ctx context.Context, r jobRow) (Conn, []string, error) {
	inv, err := s.inventory(ctx, r.UserID)
	if err != nil {
		return nil, nil, err
	}
	h, ok := inv.byID(r.ResourceID)
	if !ok || h.Host != r.Host || h.Port != r.Port || h.Username != r.Username || !inv.targetSupported(h) {
		return nil, nil, errors.New("the saved host changed")
	}
	f := Frozen{hop: h, Route: inv.route(h)}
	var secrets []string
	pw := func(x *hop) (string, error) {
		if x == nil || x.AuthType != "password" {
			return "", nil
		}
		p, err := s.o.Passwords.Password(ctx, r.UserID, x.ResourceID, x.Target)
		if err != nil {
			return "", err
		}
		defer clear(p)
		secrets = append(secrets, string(p))
		return string(p), nil
	}
	password, err := pw(&f.hop)
	if err != nil {
		return nil, nil, err
	}
	routePassword, err := pw(f.Route)
	if err != nil {
		return nil, nil, err
	}
	releaseJob, err := s.o.Quotas.Reserve(ctx, "background_job", r.UserID, 1)
	if err != nil {
		return nil, nil, err
	}
	releaseSession, err := s.o.Quotas.Reserve(ctx, "ssh_session", r.UserID, 1)
	if err != nil {
		releaseJob()
		return nil, nil, err
	}
	release := func() { releaseSession(); releaseJob() }
	guard := recoverGuard{s: s, userID: r.UserID, f: f}
	auth := func(x *hop, p string) client.Auth { return authFor(x, p, guard) }
	var routeAuth *client.Auth
	if f.Route != nil {
		a := auth(f.Route, routePassword)
		routeAuth = &a
	}
	conn, err := dialTarget(ctx, s, r.UserID, f, auth(&f.hop, password), routeAuth, func() bool { return false })
	if err != nil {
		release()
		return nil, nil, err
	}
	return &releasing{Conn: conn, release: release}, secrets, nil
}

// recoverGuard checks, right before a saved password is sent for a
// collection, that automation is on and the password is still assigned
// to the saved host.
type recoverGuard struct {
	s      *Service
	userID int64
	f      Frozen
}

func (g recoverGuard) Check(ctx context.Context) error {
	if err := g.s.enabledSwitch(ctx); err != nil {
		return err
	}
	for _, h := range []*hop{&g.f.hop, g.f.Route} {
		if h == nil || h.AuthType != "password" {
			continue
		}
		st, _, err := g.s.o.Passwords.Binding(ctx, g.userID, h.ResourceID, h.Target)
		if err != nil || st != vault.StatusReady {
			return Fail("preview_changed")
		}
	}
	return nil
}

// recoverJob collects one job; it reports whether the job is settled. A
// job the user stopped is ended first.
func (s *Service) recoverJob(ctx context.Context, conn Conn, r jobRow, secrets []string) bool {
	began := time.Unix(r.CreatedAt, 0)
	wait := min(recoverWait, max(0, time.Until(began.Add(time.Duration(r.Timeout)*time.Second+jobGrace+jobMargin))))
	if r.Cancel {
		c, err := remotecmd.JobCancel(r.Name, r.Mechanism, r.Sudo, jobGrace)
		if err != nil {
			return false
		}
		if _, err := remotecmd.Run(ctx, conn, c); err != nil {
			return false
		}
		wait = 5 * time.Second
	}
	c, err := remotecmd.JobCollect(r.Name, wait)
	if err != nil {
		return false
	}
	res, err := remotecmd.Run(ctx, conn, c)
	js, ok := remotecmd.ParseJobCollect(res)
	if err != nil || !ok || js.State == remotecmd.JobRunning {
		return false
	}
	var out *StepResult
	if js.State != remotecmd.JobMissing {
		res := jobResult(js, r.Cancel, r.Mechanism, secrets, StepOutputBytes, time.Since(began))
		out = &res
	}
	if err := s.amendRun(ctx, r, out); err != nil {
		s.o.Logger.Warn("automation: collected step not stored", "user_id", r.UserID, "error", err)
		return false
	}
	if rm, err := remotecmd.JobRemove(r.Name); err == nil && out != nil {
		_, _ = remotecmd.Run(ctx, conn, rm)
	}
	if err := s.dropJob(ctx, r.Name); err != nil {
		return false
	}
	status := StatusUnknown
	if out != nil {
		status = out.Status
	}
	s.audit("AUTOMATION_STEP_COLLECTED", "user_id", r.UserID, "outcome", status)
	return true
}

// amendRun writes a collected step into its run record. The steps after
// it never ran; the target and the run get their outcome again. Without
// out (the job is gone from the host) the record stays as it is.
func (s *Service) amendRun(ctx context.Context, r jobRow, out *StepResult) error {
	if out == nil {
		return nil
	}
	facts, err := s.facts(ctx, r.UserID)
	if err != nil {
		return storageErr(err)
	}
	var amended *Run
	err = s.o.DB.Write(ctx, func(tx *store.Tx) error {
		amended = nil
		stored, err := readRuns(ctx, tx, r.UserID)
		if err != nil {
			return err
		}
		for _, st := range stored {
			run := st.run
			if run.ID != r.RunID || r.Target >= len(run.Targets) || r.Step >= len(run.Targets[r.Target].Steps) {
				continue
			}
			joinFacts(&run, facts[run.ID])
			recoverRun(&run)
			t := &run.Targets[r.Target]
			res := *out
			budget := RunOutputBytes - run.outputBytes() + len(t.Steps[r.Step].Stdout) + len(t.Steps[r.Step].Stderr)
			if extra := len(res.Stdout) + len(res.Stderr) - max(0, budget); extra > 0 {
				res = shapeResult([2][]byte{[]byte(res.Stdout), []byte(res.Stderr)}, [2]bool{res.Truncated, false}, res.Status,
					res.Reason, res.ExitCode, nil, max(0, budget), 0)
				res.Execution, res.Duration = out.Execution, out.Duration
			}
			res.order, res.Name, res.Recovered = t.Steps[r.Step].order, t.Steps[r.Step].Name, true
			t.Steps[r.Step] = res
			resettle(&run, r.Target, r.Step)
			if !run.Finished || run.FinishedAt == nil {
				run.Finished, run.FinishedAt = true, new(pyISOTime(s.o.Now()))
			}
			amended = &run
			return storeRecovered(ctx, tx, r.UserID, []storedRun{st}, []Run{run})
		}
		return nil
	})
	if err != nil || amended == nil {
		return storageErr(err)
	}
	// The job row is removed only after the outcome is stored; the
	// facts of the collected step belong to that outcome.
	return storageErr(s.storeFacts(ctx, r.UserID, amended))
}

// resettle gives the target and the run their outcome after step k of
// target i was collected. Later steps of the target never started.
func resettle(r *Run, i, k int) {
	t := &r.Targets[i]
	for j := k + 1; j < len(t.Steps); j++ {
		st := &t.Steps[j]
		if st.Status == StatusQueued || st.Status == StatusRunning ||
			(st.Status == StatusUnknown && st.Stdout == "" && st.Stderr == "" && st.Execution == "") {
			st.Status = StatusSkipped
			if st.Detailed {
				st.Reason = nil
			}
		}
	}
	all, failed, unknown := true, false, false
	for _, st := range t.Steps {
		all = all && st.Status == StatusSucceeded
		failed = failed || st.Status == StatusFailed
		unknown = unknown || st.Status == StatusUnknown || st.Status == StatusRunning
	}
	t.Reason = nil
	switch {
	case unknown:
		t.Status = StatusUnknown
	case all:
		t.Status = StatusSucceeded
	case failed:
		t.Status = StatusFailed
	default:
		t.Status, t.Reason = StatusCancelled, new("run_interrupted")
	}
	all, failed, unknown = true, false, false
	for _, x := range r.Targets {
		all = all && x.Status == StatusSucceeded
		failed = failed || x.Status == StatusFailed
		unknown = unknown || x.Status == StatusUnknown
	}
	switch {
	case unknown:
		r.Status = StatusUnknown
	case all:
		r.Status = StatusSucceeded
	case failed:
		r.Status = StatusFailed
	default:
		r.Status = StatusCancelled
	}
}
