package automation

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// connectTimeout bounds the connection to one target, jump host included
// (the 15 s guard of the Python release).
const connectTimeout = 15 * time.Second

// runState is one run: its scheduler and the goroutines of its hosts.
type runState struct {
	s      *Service
	j      job
	a      *active
	budget *budget
	// self marks the targets that run this WebSSH: they start last, one
	// at a time (exclusive).
	self      map[int]bool
	exclusive bool

	mu        sync.Mutex
	lastCheck time.Time
	valid     bool

	persistMu sync.Mutex

	// The sessions of this run: held, attempts in flight, and changed,
	// closed and replaced when a session is given back or an attempt
	// fails (gen counts those changes).
	sessMu  sync.Mutex
	held    int
	trying  int
	gen     uint64
	changed chan struct{}
}

// check is the throttled part of cancelled(): the switch, the server,
// the saved passwords as bound at the review, and the schedule's grant.
func (rs *runState) check(ctx context.Context) bool {
	if err := rs.s.enabledSwitch(ctx); err != nil {
		return false
	}
	if rs.j.scheduled != nil && rs.j.scheduled.Check != nil && rs.j.scheduled.Check(ctx) != nil {
		return false
	}
	if rs.j.check != nil && rs.j.check(ctx) != nil {
		return false
	}
	if len(rs.j.frozen.Bindings) == 0 {
		return true
	}
	b, err := rs.s.bindings(ctx, rs.j.userID, rs.j.frozen.Targets, false)
	return err == nil && maps.Equal(b, rs.j.frozen.Bindings)
}

// cancelled reports whether the run must stop: cancelled, past its
// deadline, or its grant no longer holds (checked at most every 250 ms
// unless force).
func (rs *runState) cancelled(force bool) bool {
	if rs.a.isStopped() || rs.a.ctx.Err() != nil {
		return true
	}
	rs.mu.Lock()
	due := force || rs.lastCheck.IsZero() || time.Since(rs.lastCheck) > recheckEvery
	if due {
		rs.lastCheck = time.Now()
	}
	valid := rs.valid
	rs.mu.Unlock()
	if due {
		valid = rs.check(rs.a.ctx)
		rs.mu.Lock()
		rs.valid = valid
		rs.mu.Unlock()
	}
	return !valid
}

// watch cancels ctx when the run must stop while a step or a connection
// attempt waits.
func (rs *runState) watch(ctx context.Context) (context.Context, func()) {
	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(recheckEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-wctx.Done():
				return
			case <-rs.a.stopped:
				cancel()
				return
			case <-t.C:
				if rs.cancelled(false) {
					cancel()
					return
				}
			}
		}
	}()
	return wctx, func() { close(done); cancel() }
}

// persist stores the record as it is now. Hosts that work in parallel
// persist one at a time, each with the newest snapshot, so an older
// snapshot never overwrites a newer one.
func (rs *runState) persist() {
	if err := rs.store(); err != nil {
		rs.s.o.Logger.Warn("automation: run record not stored", "user_id", rs.j.userID, "error", err)
	}
}

func (rs *runState) store() error {
	rs.persistMu.Lock()
	defer rs.persistMu.Unlock()
	return rs.s.persist(rs.a.ctx, rs.j.userID, rs.a.snapshot())
}

// run is _work.
func (s *Service) run(j job, a *active, budget int) {
	rs := &runState{s: s, j: j, a: a, valid: true, changed: make(chan struct{}),
		budget: newBudget(budget, len(j.frozen.Targets), s.o.MaxParallelHosts)}
	defer func() {
		s.finish(rs)
		s.mu.Lock()
		delete(s.active, j.userID)
		s.mu.Unlock()
		a.cancel()
	}()
	a.update(func(r *Run) { r.Status = StatusRunning })
	if err := s.validate(a.ctx, j.userID, j.frozen); err != nil {
		rs.skipFrom(0, err)
		return
	}
	rs.self = s.selfTargets(a.ctx, j.userID, j.frozen.Targets)
	rs.schedule()
}

// skipFrom records that nothing was sent to the targets from index i on,
// with the reason, instead of an ambiguous outcome.
func (rs *runState) skipFrom(i int, err error) {
	reason := skipReason(err)
	rs.a.update(func(r *Run) {
		for k := i; k < len(r.Targets); k++ {
			r.Targets[k].Status = StatusSkipped
			r.Targets[k].Reason = new(reason)
		}
	})
}

func skipReason(err error) string {
	reason := Code(err)
	if !slices.Contains(connectionReasons, reason) {
		reason = "preview_changed"
	}
	return reason
}

// secret returns the saved password of a password hop.
func (rs *runState) secret(ctx context.Context, h *hop) ([]byte, error) {
	if h == nil || h.AuthType != "password" {
		return nil, nil
	}
	p, err := rs.s.o.Passwords.Password(ctx, rs.j.userID, h.ResourceID, h.Target)
	if err != nil {
		if c := faultCode(err); c == "credential_missing" {
			return nil, Fail(c)
		}
		return nil, Fail("preview_changed")
	}
	return p, nil
}

// outcome is the end of one host's work.
type outcome struct {
	ok bool
	// deferred: the probe found this WebSSH on the host; it runs later,
	// alone.
	deferred bool
	// skipped is the reason the host was skipped before anything was
	// sent; global when the review no longer holds for any host.
	skipped *string
	global  bool
}

// target runs the steps on one host.
func (rs *runState) target(i int) outcome {
	s, ctx, f := rs.s, rs.a.ctx, rs.j.frozen.Targets[i]
	skip := func(err error, global bool) outcome {
		reason := skipReason(err)
		rs.a.update(func(r *Run) { r.Targets[i].Status, r.Targets[i].Reason = StatusSkipped, new(reason) })
		return outcome{skipped: &reason, global: global}
	}
	if err := s.validate(ctx, rs.j.userID, rs.j.frozen); err != nil {
		return skip(err, true)
	}
	password, err := rs.secret(ctx, &f.hop)
	if err != nil {
		return skip(err, false)
	}
	defer clear(password)
	routePassword, err := rs.secret(ctx, f.Route)
	if err != nil {
		return skip(err, false)
	}
	defer clear(routePassword)
	var secrets []string
	for _, p := range [][]byte{password, routePassword} {
		if len(p) > 0 {
			secrets = append(secrets, string(p))
		}
	}
	h := &hostSession{rs: rs, i: i, f: f, password: string(password), routePassword: string(routePassword)}
	h.conn, err = rs.connect(ctx, i, f, h.password, h.routePassword, false)
	if err == nil {
		if h.probeHost() && !rs.exclusive {
			// The scheduler puts the host back in the queue.
			h.close()
			return outcome{deferred: true}
		}
		rs.steps(h, secrets)
		h.close()
	}
	// WebSSH shut down before the host was reached: no connection failed.
	interrupted := err != nil && rs.a.abandon.Load()
	rs.a.update(func(r *Run) {
		settleTarget(&r.Targets[i], err, rs.cancelled(false))
		if interrupted {
			r.Targets[i].Reason = new("run_interrupted")
		}
	})
	rs.persist()
	return outcome{ok: rs.a.snapshot().Targets[i].Status == StatusSucceeded}
}

// settleTarget sets the outcome of a target after its steps or a
// failed connection; queued steps were skipped.
func settleTarget(t *Target, connErr error, cancelled bool) {
	open := false
	for _, st := range t.Steps {
		open = open || st.Status == StatusUnknown || st.Status == StatusRunning
	}
	if connErr != nil {
		switch {
		case open:
			t.Reason, t.Status = new("run_interrupted"), StatusUnknown
		case cancelled:
			t.Reason, t.Status = new(connectionReason(connErr)), StatusCancelled
		default:
			t.Reason, t.Status = new(connectionReason(connErr)), StatusFailed
		}
	} else {
		all, failed := true, false
		for _, st := range t.Steps {
			all = all && st.Status == StatusSucceeded
			failed = failed || st.Status == StatusFailed
		}
		switch {
		case open:
			t.Status = StatusUnknown
		case all:
			t.Status = StatusSucceeded
		case failed:
			t.Status = StatusFailed
		default:
			t.Status = StatusCancelled
		}
	}
	for k := range t.Steps {
		if t.Steps[k].Status == StatusQueued {
			t.Steps[k].Status = StatusSkipped
		}
	}
}

// connectionReason is connection_reason for the errors of the dialer.
func connectionReason(err error) string {
	if c := Code(err); slices.Contains(connectionReasons, c) {
		return c
	}
	switch {
	case fault.Is(err, fault.HostKeyNotAccepted):
		return "host_key_required"
	case fault.Is(err, fault.HostKeyRevoked):
		return "host_key_revoked"
	case fault.Is(err, fault.HostKeyChanged):
		return "host_key_changed"
	case fault.Is(err, fault.AuthFailed):
		return "authentication_failed"
	case fault.Is(err, fault.Timeout), errors.Is(err, context.DeadlineExceeded):
		return "connect_timeout"
	case fault.Is(err, fault.TailnetRouteRestricted):
		return "tailscale_route_restricted"
	}
	return "connection_failed"
}

// steps runs the runbook on a host, one step after the other.
func (rs *runState) steps(h *hostSession, secrets []string) {
	i, f := h.i, h.f
	login := Login{Host: f.Host, Port: int(f.Port), User: f.Username, JumpHostID: f.JumpHostID}
	for k, step := range rs.j.frozen.Runbook.Steps {
		if rs.cancelled(true) {
			return
		}
		rs.a.update(func(r *Run) { r.Targets[i].Steps[k].Status = StatusRunning })
		rs.persist()
		res := rs.step(h, k, step, secrets)
		rs.budget.spend(i, len(res.Stdout)+len(res.Stderr))
		rs.a.update(func(r *Run) {
			res.order, res.Name = r.Targets[i].Steps[k].order, r.Targets[i].Steps[k].Name
			r.Targets[i].Steps[k] = res
		})
		if res.Status == StatusRunning {
			// WebSSH shuts down; the job goes on and is collected later.
			return
		}
		if rs.s.o.Facts != nil {
			_ = rs.s.o.Facts.StepFinished(rs.a.ctx, rs.j.userID, f.ResourceID, login, step, res)
		}
		if res.Status != StatusSucceeded {
			return
		}
	}
}
