package automation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// Bounds of a detached step (ADR 0012).
const (
	// jobGrace is the time between SIGTERM and SIGKILL when a job ends
	// by its time limit or by a cancel.
	jobGrace = 10 * time.Second
	// jobMargin is how long WebSSH keeps asking after the job's own
	// limit should have ended it.
	jobMargin = 60 * time.Second
	// collectWait is how long one collection waits on the host.
	collectWait = 10 * time.Second
	// maxRedialDelay bounds the wait between attempts to reconnect.
	maxRedialDelay = 15 * time.Second
)

// hostSession is the connection of one host of a run. A detached step
// survives the loss of the connection: the session reconnects to collect
// the outcome.
type hostSession struct {
	rs            *runState
	i             int
	f             Frozen
	password      string
	routePassword string
	conn          Conn
	probe         remotecmd.Probe
}

func (h *hostSession) close() {
	if h.conn != nil {
		_ = h.conn.Close()
		h.conn = nil
	}
}

// probeHost asks the host which job mechanisms it offers and whether it
// runs this WebSSH; it reports the latter. Without Detach, or when the
// answer is not understood, every step runs in the session.
func (h *hostSession) probeHost() bool {
	h.probe = remotecmd.Probe{User: remotecmd.JobNone, Root: remotecmd.JobNone}
	s := h.rs.s
	if !s.o.Detach {
		return false
	}
	c, err := remotecmd.JobProbe(s.o.Self)
	if err != nil {
		return false
	}
	ctx, done := h.rs.watch(h.rs.a.ctx)
	res, err := remotecmd.Run(ctx, h.conn, c)
	done()
	p, ok := remotecmd.ParseJobProbe(res)
	if err != nil || !ok {
		return false
	}
	h.probe = p
	if s.o.Self.BootID != "" && s.o.Jobs != nil {
		if err := s.markSelfHost(h.rs.a.ctx, h.rs.j.userID, h.f.ResourceID, p.Self); err != nil {
			s.o.Logger.Warn("automation: probe result not stored", "user_id", h.rs.j.userID, "error", err)
		}
	}
	return p.Self
}

func (h *hostSession) mechanism(sudo bool) string {
	if sudo {
		return h.probe.Root
	}
	return h.probe.User
}

// exec runs a job command that may be repeated (collect, remove,
// cancel). A failed channel or connection is opened again, with growing
// pauses, until it works, ctx ends or the deadline passes. A refused
// sign-in or an untrusted host key is not repeated: the outcome is left
// to Reconcile, which waits longer after each refusal.
func (h *hostSession) exec(ctx context.Context, c remotecmd.Command, deadline time.Time, cleanup bool) (remotecmd.Result, error) {
	delay := time.Second
	for {
		var err error
		if h.conn == nil {
			h.conn, err = h.rs.connect(ctx, h.i, h.f, h.password, h.routePassword, cleanup)
			if _, refused := refusal(err); refused {
				h.rs.s.noteDial(endpoint{h.rs.j.userID, h.f.ResourceID, h.f.Host, h.f.Port, h.f.Username}, err)
				return remotecmd.Result{}, err
			}
		}
		if err == nil {
			var res remotecmd.Result
			if res, err = remotecmd.Run(ctx, h.conn, c); err == nil {
				return res, nil
			}
			h.close()
		}
		if ctx.Err() != nil || !time.Now().Add(delay).Before(deadline) {
			return remotecmd.Result{}, err
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return remotecmd.Result{}, ctx.Err()
		}
		delay = min(2*delay, maxRedialDelay)
	}
}

// newJobName names the job of step k on target i of a run: the start of
// the run id, the position and a random part. It holds no user data.
func newJobName(runID string, i, k int) string {
	id := strings.ReplaceAll(runID, "-", "")
	if len(id) < 12 || strings.Trim(id[:12], "0123456789abcdef") != "" {
		id = "000000000000"
	}
	var r [4]byte
	_, _ = rand.Read(r[:])
	return "webssh-job-" + id[:12] + "-t" + strconv.Itoa(i) + "-s" + strconv.Itoa(k) + "-" + hex.EncodeToString(r[:])
}

// step runs one step: as a job when the host offers one, otherwise in the
// session as before.
func (rs *runState) step(h *hostSession, k int, step Step, secrets []string) StepResult {
	if rs.s.o.Detach && h.conn != nil && h.mechanism(step.Sudo) != remotecmd.JobNone {
		return rs.detached(h, k, step, secrets)
	}
	return rs.attached(h, step, secrets)
}

func (rs *runState) attached(h *hostSession, step Step, secrets []string) StepResult {
	if h.conn == nil {
		return StepResult{Status: StatusFailed, Reason: new("dispatch_failed"), Duration: "0", Detailed: true}
	}
	ctx, done := rs.watch(rs.a.ctx)
	res := runStep(ctx, h.conn, step, func() bool { return rs.cancelled(false) }, secrets, rs.budget.remaining(h.i), rs.s.o.Now)
	done()
	if rs.a.abandon.Load() && res.Status == StatusUnknown && res.Reason != nil && *res.Reason == "cancelled" {
		// WebSSH shut down under the step; nobody stopped the run.
		res.Reason = new("run_interrupted")
	}
	if rs.s.o.Detach {
		res.Execution = executionAttached
	}
	return res
}

// detached starts the step as a job and waits for its outcome.
func (rs *runState) detached(h *hostSession, k int, step Step, secrets []string) StepResult {
	s, i := rs.s, h.i
	began := time.Now()
	mech := h.mechanism(step.Sudo)
	spec := remotecmd.JobSpec{Name: newJobName(rs.a.record.ID, i, k), Sudo: step.Sudo, Mechanism: mech,
		Timeout: time.Duration(step.Timeout) * time.Second, Grace: jobGrace}
	cmd, err := remotecmd.JobStart(spec, step.Command)
	if err != nil {
		return StepResult{Status: StatusFailed, Reason: new("dispatch_failed"), Duration: "0", Detailed: true}
	}
	if rs.cancelled(true) {
		return StepResult{Status: StatusCancelled, Reason: new("cancelled"), Duration: "0", Detailed: true}
	}
	if step.Sudo && mech != remotecmd.JobSystemd {
		mech = remotecmd.JobSetsid
	} else if !step.Sudo && mech != remotecmd.JobSystemdUser {
		mech = remotecmd.JobSetsid
	}
	inc, err := s.incarnation(rs.a.ctx, rs.j.userID)
	row := jobRow{Name: spec.Name, UserID: rs.j.userID, RunID: rs.a.record.ID, Target: i, Step: k, ResourceID: h.f.ResourceID,
		Host: h.f.Host, Port: h.f.Port, Username: h.f.Username, Mechanism: mech, Sudo: step.Sudo, Timeout: step.Timeout,
		CreatedAt: s.o.Now().Unix(), Incarnation: inc}
	// The row comes first: whatever happens after the start reaches the
	// host, a later start of WebSSH knows the job.
	if err == nil {
		err = s.addJob(rs.a.ctx, row)
	}
	if err != nil {
		s.o.Logger.Warn("automation: job not recorded, the step runs in the session", "user_id", rs.j.userID, "error", err)
		return rs.attached(h, step, secrets)
	}
	rs.a.update(func(r *Run) { r.Targets[i].Steps[k].Execution = mech })
	rs.persist()
	// The start is not interrupted by a stop: it takes seconds, and its
	// answer says whether the job exists. A stop is handled right after.
	res, err := remotecmd.Run(context.WithoutCancel(rs.a.ctx), h.conn, cmd)
	st := remotecmd.Started{}
	if err == nil {
		st = remotecmd.ParseJobStart(res)
	} else {
		h.close()
	}
	switch st.Outcome {
	case remotecmd.JobUnavailable:
		rs.dropJob(row)
		rs.a.update(func(r *Run) { r.Targets[i].Steps[k].Execution = "" })
		return rs.attached(h, step, secrets)
	case remotecmd.JobRefused:
		// sudo -n refused (a password is required): nothing was started.
		// The step carries sudo's message as in 3.4.2, and no execution.
		h.remove(row)
		rs.a.update(func(r *Run) { r.Targets[i].Steps[k].Execution = "" })
		return shapeResult([2][]byte{nil, res.Stderr}, [2]bool{false, res.StderrTruncated}, StatusFailed, new("nonzero_exit"),
			new(int64(st.Status)), secrets, rs.budget.remaining(i), time.Since(began))
	case remotecmd.JobStarted:
		if st.Mechanism != mech {
			row.Mechanism = st.Mechanism
			_ = s.setJobMechanism(rs.a.ctx, row.Name, row.Mechanism)
			rs.a.update(func(r *Run) { r.Targets[i].Steps[k].Execution = row.Mechanism })
		}
	}
	return rs.await(h, row, spec, began, st.Outcome == remotecmd.JobStarted, secrets)
}

func (rs *runState) dropJob(row jobRow) {
	if err := rs.s.dropJob(rs.a.ctx, row.Name); err != nil {
		rs.s.o.Logger.Warn("automation: job record not removed", "user_id", row.UserID, "error", err)
	}
}

// remove deletes the job's directory on the host and its row.
func (h *hostSession) remove(row jobRow) {
	if c, err := remotecmd.JobRemove(row.Name); err == nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(h.rs.a.ctx), 45*time.Second)
		_, _ = h.exec(ctx, c, time.Now().Add(30*time.Second), true)
		cancel()
	}
	h.rs.dropJob(row)
}

// openOutcome is the result of a step whose outcome WebSSH could not collect;
// the row stays, so the collection is tried again later.
func openOutcome(row jobRow, reason string, began time.Time) StepResult {
	return StepResult{Status: StatusUnknown, Reason: new(reason), Duration: durationText(time.Since(began).Seconds()),
		Detailed: true, Execution: row.Mechanism}
}

// await collects the outcome of a started job. A stop by the user ends
// the job; a shutdown of WebSSH leaves it running (Status running, the
// row stays for Reconcile).
func (rs *runState) await(h *hostSession, row jobRow, spec remotecmd.JobSpec, began time.Time, confirmed bool, secrets []string) StepResult {
	deadline := began.Add(spec.Timeout + spec.Grace + jobMargin)
	for {
		if rs.a.abandon.Load() {
			return StepResult{Status: StatusRunning, Duration: "0", Detailed: true, Execution: row.Mechanism}
		}
		if rs.cancelled(false) {
			return rs.endJob(h, row, spec, began, secrets)
		}
		c, err := remotecmd.JobCollect(row.Name, max(0, min(collectWait, time.Until(deadline))))
		if err != nil {
			return openOutcome(row, "channel_lost", began)
		}
		ctx, done := rs.watch(rs.a.ctx)
		res, err := h.exec(ctx, c, deadline, false)
		done()
		if err != nil {
			if rs.a.isStopped() || rs.cancelled(false) {
				continue
			}
			// exec gave up: the deadline is too close for another
			// attempt. The outcome is collected later.
			return openOutcome(row, "channel_lost", began)
		}
		js, ok := remotecmd.ParseJobCollect(res)
		switch {
		case !ok:
			return openOutcome(row, "channel_lost", began)
		case js.State == remotecmd.JobRunning:
			if time.Now().After(deadline) {
				return openOutcome(row, "timeout", began)
			}
		case js.State == remotecmd.JobMissing:
			rs.dropJob(row)
			if confirmed {
				return openOutcome(row, "run_interrupted", began)
			}
			return StepResult{Status: StatusFailed, Reason: new("dispatch_failed"), Duration: "0", Detailed: true}
		default:
			return rs.settle(h, row, jobResult(js, false, row.Mechanism, secrets, rs.budget.remaining(h.i), time.Since(began), false))
		}
	}
}

// endJob ends a job the user (or the run's grant) stopped and collects
// what it left. The stop is recorded first: when it does not reach the
// host, Reconcile ends the job before it collects it.
func (rs *runState) endJob(h *hostSession, row jobRow, spec remotecmd.JobSpec, began time.Time, secrets []string) StepResult {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(rs.a.ctx), spec.Grace+2*jobMargin)
	defer cancel()
	if err := rs.s.requestCancel(ctx, row.Name); err != nil {
		rs.s.o.Logger.Warn("automation: cancel of a job not recorded", "user_id", row.UserID, "error", err)
	}
	deadline := time.Now().Add(spec.Grace + jobMargin)
	c, err := remotecmd.JobCancel(row.Name, row.Mechanism, row.Sudo, spec.Grace)
	if err != nil {
		return openOutcome(row, "cancelled", began)
	}
	if _, err := h.exec(ctx, c, deadline, true); err != nil {
		return openOutcome(row, "cancelled", began)
	}
	coll, _ := remotecmd.JobCollect(row.Name, 5*time.Second)
	res, err := h.exec(ctx, coll, deadline, true)
	js, ok := remotecmd.ParseJobCollect(res)
	switch {
	case err != nil || !ok || js.State == remotecmd.JobRunning:
		return openOutcome(row, "cancelled", began)
	case js.State == remotecmd.JobMissing:
		rs.dropJob(row)
		return openOutcome(row, "cancelled", began)
	}
	return rs.settle(h, row, jobResult(js, true, row.Mechanism, secrets, rs.budget.remaining(h.i), time.Since(began), false))
}

// settle stores a collected outcome in the run record and only then
// removes the job: until the record holds it, the job's directory and row
// are its only copies. When the record cannot be stored, both stay and
// Reconcile collects the job once the run has ended.
func (rs *runState) settle(h *hostSession, row jobRow, out StepResult) StepResult {
	rs.a.update(func(r *Run) {
		st := &r.Targets[row.Target].Steps[row.Step]
		res := out
		res.order, res.Name = st.order, st.Name
		*st = res
	})
	if err := rs.store(); err != nil {
		rs.s.o.Logger.Warn("automation: collected step not stored, the job stays for the next collection", "user_id", row.UserID, "error", err)
		return out
	}
	h.remove(row)
	return out
}

// jobResult is the step outcome of a job that ended. The job's own time
// limit makes it failed with reason timeout; a cancel that ended it makes
// it cancelled; a runner that vanished (the host restarted) leaves it
// unknown.
// jobResult is the outcome of a collected job. Its duration is the run
// time the host recorded where known (whole seconds only for a step
// collected after a restart, when took is the time until the collection),
// else took.
func jobResult(js remotecmd.JobState, cancelled bool, mechanism string, secrets []string, budget int, took time.Duration, recovered bool) StepResult {
	if d, ok := js.RunTime(recovered); ok {
		took = d
	}
	var exit *int64
	if js.HasExit {
		exit = new(int64(js.Exit))
	}
	status, reason := StatusSucceeded, (*string)(nil)
	switch {
	case js.State == remotecmd.JobUnstarted:
		status, reason = StatusFailed, new("dispatch_failed")
	case js.State == remotecmd.JobLost && cancelled:
		status, reason = StatusUnknown, new("cancelled")
	case js.State == remotecmd.JobLost:
		status, reason = StatusUnknown, new("run_interrupted")
	case js.TimedOut:
		status, reason = StatusFailed, new("timeout")
	case js.Exit == 0:
	case cancelled:
		status, reason = StatusCancelled, new("cancelled")
	default:
		status, reason = StatusFailed, new("nonzero_exit")
	}
	out := shapeResult([2][]byte{js.Stdout, js.Stderr}, js.Over, status, reason, exit, secrets, budget, took)
	out.Execution = mechanism
	if js.Mechanism != "" {
		out.Execution = js.Mechanism
	}
	return out
}
