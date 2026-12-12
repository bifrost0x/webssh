package automation

import (
	"context"
	"errors"
	"time"

	"github.com/bifrost0x/webssh/internal/pystr"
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
	open, err := s.checkAccount(ctx, userID, open)
	if err != nil {
		return len(open)
	}
	if len(open)+len(stale) == 0 {
		return 0
	}
	if s.enabledSwitch(ctx) != nil {
		return len(open)
	}
	if !s.blocks.due(rowEndpoint(rows[0]), s.o.Now()) {
		// The host refused the last sign-in: no new attempt yet.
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
	release, err := s.reserveCollection(ctx, r.UserID)
	if err != nil {
		return nil, nil, err
	}
	guard := recoverGuard{s: s, userID: r.UserID, f: f}
	auth := func(x *hop, p string) client.Auth { return authFor(x, p, guard) }
	var routeAuth *client.Auth
	if f.Route != nil {
		a := auth(f.Route, routePassword)
		routeAuth = &a
	}
	conn, err := dialTarget(ctx, s, r.UserID, f, auth(&f.hop, password), routeAuth, func() bool { return false })
	s.noteDial(rowEndpoint(r), err)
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
		res := jobResult(js, r.Cancel, r.Mechanism, secrets, StepOutputBytes, time.Since(began), true)
		out = &res
	}
	// The end on this clock: the start of the job plus the run time the
	// host measured, never later than now. The host's clock itself may be
	// off.
	ended := s.o.Now()
	if d, ok := js.RunTime(true); ok && began.Add(d).Before(ended) {
		ended = began.Add(d)
	}
	if err := s.amendRun(ctx, r, out, ended); err != nil {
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
func (s *Service) amendRun(ctx context.Context, r jobRow, out *StepResult, ended time.Time) error {
	if out == nil {
		return nil
	}
	facts, err := s.facts(ctx, r.UserID)
	if err != nil {
		return storageErr(err)
	}
	open := map[stepKey]bool{{r.Target, r.Step}: true}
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
			joinFacts(&run, facts[run.ID], open)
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
			// The run ends with the last step that ended: a collected step
			// moves the end recorded at the interruption to its own.
			run.Finished, run.FinishedAt = true, new(pystr.IsoformatUTC(laterEnd(run.FinishedAt, ended)))
			amended = &run
			return storeRecovered(ctx, tx, r.UserID, []storedRun{st}, []Run{run})
		}
		return nil
	})
	if err != nil {
		return storageErr(err)
	}
	if amended == nil {
		// The run left the history while its job was open (deleted,
		// trimmed, or deleted by a release before 3.4.3): the outcome has
		// no record to go to. It is not dropped without a trace.
		s.audit("AUTOMATION_STEP_COLLECTED_WITHOUT_RUN", "user_id", r.UserID, "run_id", r.RunID, "outcome", out.Status)
		return nil
	}
	// The job row is removed only after the outcome is stored; the
	// facts of the collected step belong to that outcome. Only this
	// step's: hosts of one run are collected in parallel.
	st := amended.Targets[r.Target].Steps[r.Step]
	return storageErr(s.storeStepFact(ctx, r.UserID, r.RunID, stepKey{r.Target, r.Step}, stepFact{st.Execution, st.Recovered}))
}

// laterEnd is the later of a recorded finished_at and end.
func laterEnd(recorded *string, end time.Time) time.Time {
	if recorded != nil {
		if t, err := time.Parse("2006-01-02T15:04:05.999999-07:00", *recorded); err == nil && t.After(end) {
			return t
		}
	}
	return end
}

// resettle gives the target and the run their outcome after step k of
// target i was collected. Later steps of the target never started: they
// are skipped, not run now. Starting them without the run (its review,
// its grant, its deadline and someone watching) is not what was
// approved; the run is left unknown, interrupted, so it is checked and
// started again. Only a stop by the user makes the outcome cancelled.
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
	all, failed, unknown, cancelled := true, false, false, false
	for _, st := range t.Steps {
		all = all && st.Status == StatusSucceeded
		failed = failed || st.Status == StatusFailed
		unknown = unknown || st.Status == StatusUnknown || st.Status == StatusRunning
		cancelled = cancelled || st.Status == StatusCancelled
	}
	t.Reason = nil
	switch {
	case unknown:
		t.Status = StatusUnknown
	case all:
		t.Status = StatusSucceeded
	case failed:
		t.Status = StatusFailed
	case cancelled:
		t.Status = StatusCancelled
	default:
		// Steps were left out by the restart, not by anyone.
		t.Status, t.Reason = StatusUnknown, new("run_interrupted")
	}
	all, failed, unknown, cancelled = true, false, false, false
	refused := false
	for _, x := range r.Targets {
		all = all && x.Status == StatusSucceeded
		failed = failed || x.Status == StatusFailed
		unknown = unknown || x.Status == StatusUnknown
		cancelled = cancelled || x.Status == StatusCancelled
		// A host skipped with a reason was refused before anything was
		// sent (the review no longer held, stop on error); one without a
		// reason was not started when WebSSH stopped.
		refused = refused || (x.Status == StatusSkipped && x.Reason != nil)
	}
	switch {
	case unknown:
		r.Status = StatusUnknown
	case all:
		r.Status = StatusSucceeded
	case failed, refused:
		r.Status = StatusFailed
	case cancelled:
		r.Status = StatusCancelled
	default:
		r.Status = StatusUnknown
	}
}
