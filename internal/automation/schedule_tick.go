package automation

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// Tick is the scheduler job (registered with internal/jobs, every
// ScheduleTickInterval, singleton). It first pauses every schedule whose
// claim is too old for its run to be alive, with an unknown outcome; only
// a new approval resumes it. Then, while automation is on and the server
// takes work, it dispatches the due slots, oldest first: each slot runs at
// most once, a late slot is recorded as missed and a slot whose previous
// run still holds its claim, or has a step left on a host, as an
// overlap. A schedule whose approval no longer holds is paused and needs
// a new review.
func (s *Schedules) Tick(ctx context.Context) error {
	if !s.Runs() {
		return nil
	}
	now := s.o.Now()
	nowSec := unixSeconds(now)
	s.expireRetries(now)
	err := s.o.DB.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE automation_schedules SET enabled = 0, last_status = ?,
			claim_id = NULL, claimed_at = NULL, revision = revision + 1
			WHERE claim_id IS NOT NULL AND (claimed_at IS NULL OR claimed_at < ?)`, StatusUnknown, nowSec-staleClaim.Seconds())
		return err
	})
	if err != nil {
		return storageFault(err)
	}
	if enabled, _, err := s.o.Policy.AutomationPolicy(ctx); err != nil || !enabled || s.o.Draining() {
		return storageFault(err)
	}
	var due []scheduleRow
	err = s.o.DB.Read(ctx, func(tx *store.Tx) error {
		var err error
		due, err = querySchedules(ctx, tx, `WHERE enabled = 1 AND next_at <= ? ORDER BY next_at, id LIMIT ?`, nowSec, scheduleBatch)
		return err
	})
	if err != nil {
		return storageFault(err)
	}
	for _, r := range due {
		if ctx.Err() != nil || s.o.Draining() {
			return nil
		}
		s.dispatch(ctx, r)
	}
	return nil
}

// dispatch handles one due slot: it checks the approval, decides the
// status of the slot, records it and, for a slot that runs, starts the
// run.
func (s *Schedules) dispatch(ctx context.Context, r scheduleRow) {
	now := s.o.Now()
	if err := s.validateApproval(ctx, r.UserID, r.Approval); err != nil {
		if !transientFailure(ctx, err) {
			s.needsReview(ctx, r, r.Revision, 1)
		}
		return
	}
	// A retried slot is followed by the next slot after it, so ending the
	// retry never skips a slot that came due meanwhile.
	from := now
	if _, retry := s.retryOf(r); retry {
		from = fromUnixSeconds(r.NextAt)
	}
	future, err := NextDue(r.Cron, r.Zone, from)
	if err != nil {
		s.needsReview(ctx, r, r.Revision, 1)
		return
	}
	status, ok := s.slotStatus(ctx, r, now)
	if !ok {
		return
	}
	c := newSlotClaim(r, status, now)
	err = s.o.DB.Write(ctx, func(tx *store.Tx) error {
		var err error
		ok, err = execOne(ctx, tx, `UPDATE automation_schedules SET next_at = ?, last_status = ?, revision = ?, claim_id = ?, claimed_at = ?
			WHERE id = ? AND revision = ? AND next_at = ? AND enabled = 1`,
			unixSeconds(future), status, c.revision, c.id, c.at, r.ID, r.Revision, r.NextAt)
		return err
	})
	if err == nil && ok {
		s.forgetRetry(r.ID)
	}
	if err != nil || !ok || status != StatusRunning {
		return
	}
	if err := s.o.Workflows.StartScheduled(ctx, s.scheduledRun(r, c)); err != nil {
		s.settleFailedStart(ctx, r, c.id.String, now, err)
	}
}

// retrySlot is a slot skipped for lack of capacity: its time (next_at)
// and until when it is tried again.
type retrySlot struct {
	at    float64
	until time.Time
}

// retryOf reports whether r's due slot is one skipped for lack of
// capacity, and until when it may still start.
func (s *Schedules) retryOf(r scheduleRow) (time.Time, bool) {
	s.retryMu.Lock()
	defer s.retryMu.Unlock()
	rs, ok := s.retries[r.ID]
	if !ok || rs.at != r.NextAt {
		delete(s.retries, r.ID)
		return time.Time{}, false
	}
	return rs.until, true
}

// expireRetries drops the retries that ended unseen, such as those of a
// deleted or edited schedule; one whose slot is still due is decided by
// slotStatus first, which needs it.
func (s *Schedules) expireRetries(now time.Time) {
	s.retryMu.Lock()
	defer s.retryMu.Unlock()
	for id, rs := range s.retries {
		if now.Sub(rs.until) > time.Hour {
			delete(s.retries, id)
		}
	}
}

func (s *Schedules) forgetRetry(id string) {
	s.retryMu.Lock()
	delete(s.retries, id)
	s.retryMu.Unlock()
}

// retryUntil is until when a slot of r skipped at now may be tried again:
// retryFor after the slot, never past the next slot of the schedule. ok is
// false when that time has passed.
func retryUntil(r scheduleRow, now time.Time) (time.Time, bool) {
	slot := fromUnixSeconds(r.NextAt)
	until := slot.Add(retryFor)
	if next, err := NextDue(r.Cron, r.Zone, slot); err == nil && next.Before(until) {
		until = next
	}
	return until, now.Before(until)
}

// slotStatus decides how a due slot is recorded: running, missed, or an
// overlap while an earlier run still holds its claim or has a step on a
// host. ok is false when the host state is unreadable; the slot then
// stays due for the next tick.
func (s *Schedules) slotStatus(ctx context.Context, r scheduleRow, now time.Time) (status string, ok bool) {
	switch {
	case r.ClaimID.Valid:
		return StatusOverlap, true
	case now.Sub(fromUnixSeconds(r.NextAt)) >= missedAfter:
		until, retry := s.retryOf(r)
		if !retry {
			return StatusMissed, true
		}
		if !now.Before(until) {
			return StatusSkipped, true
		}
	}
	// A detached step outlives the claim of its run (a restart during the
	// step). Unless it is known to be over, the slot waits.
	on, err := s.o.Workflows.OnHost(ctx, r.UserID, r.ID)
	if err != nil {
		s.warnHostUnreadable(r, now, err)
		return "", false
	}
	s.clearHostWarning(r.ID)
	if on {
		return StatusOverlap, true
	}
	return StatusRunning, true
}

// hostWarnEvery is how often one schedule logs that the state of its host
// is unreadable while the condition lasts; the tick retries every
// ScheduleTickInterval.
const hostWarnEvery = 15 * time.Minute

// warnHostUnreadable logs, at most once per hostWarnEvery and schedule,
// that a due slot waits because the host state cannot be read.
func (s *Schedules) warnHostUnreadable(r scheduleRow, now time.Time, err error) {
	s.warnMu.Lock()
	last, seen := s.warned[r.ID]
	due := !seen || now.Sub(last) >= hostWarnEvery
	if due {
		s.warned[r.ID] = now
	}
	s.warnMu.Unlock()
	if due {
		s.o.Logger.Warn("automation: scheduled slot waits, the state of its earlier steps cannot be read",
			"user_id", r.UserID, "schedule_id", r.ID, "error", err)
	}
}

func (s *Schedules) clearHostWarning(id string) {
	s.warnMu.Lock()
	delete(s.warned, id)
	s.warnMu.Unlock()
}

// slotClaim is what a dispatch records on the schedule.
type slotClaim struct {
	revision int64
	id       sql.NullString
	at       sql.NullFloat64
}

// newSlotClaim fences the schedule for a slot. A running slot gets a new
// claim and revision; an overlap keeps both, since it must not fence the
// run that is still authorised.
func newSlotClaim(r scheduleRow, status string, now time.Time) slotClaim {
	c := slotClaim{revision: r.Revision + 1, id: r.ClaimID, at: r.ClaimedAt}
	switch status {
	case StatusOverlap:
		c.revision = r.Revision
	case StatusRunning:
		c.id = sql.NullString{String: newClaim(), Valid: true}
		c.at = sql.NullFloat64{Float64: unixSeconds(now), Valid: true}
	}
	return c
}

// scheduledRun is the run of a claimed slot; every check and saved
// password goes through the claim.
func (s *Schedules) scheduledRun(r scheduleRow, c slotClaim) ScheduledRun {
	claim := c.id.String
	run := ScheduledRun{UserID: r.UserID, ScheduleID: r.ID, ClaimID: claim, Snapshot: r.Approval.snapshot()}
	run.Check = func(ctx context.Context) error { return s.validateRun(ctx, r.UserID, r.ID, c.revision, claim) }
	run.Password = func(ctx context.Context, hop jsontext.Value) ([]byte, error) {
		if err := run.Check(ctx); err != nil {
			return nil, err
		}
		if s.o.Passwords == nil {
			return nil, fault.New(fault.CredentialsDisabled, "")
		}
		return s.o.Passwords.SchedulePassword(ctx, r.UserID, hop, r.Approval.Binding)
	}
	run.Finish = func(ctx context.Context, status string) { s.finish(ctx, r.UserID, r.ID, claim, status) }
	return run
}

// settleFailedStart records a run that did not start: lack of capacity
// skips the slot, a refused start pauses the schedule for review, and an
// ambiguous start pauses it with an unknown outcome. A slot skipped
// because every run slot was in use (busy) stays due, so a later tick
// starts it once a run ends (retryUntil).
func (s *Schedules) settleFailedStart(ctx context.Context, r scheduleRow, claim string, now time.Time, err error) {
	notDispatched, skip := transient(err)
	var nd *NotDispatchedError
	until, retry := retryUntil(r, now)
	retry = retry && errors.As(err, &nd) && nd.Code == fault.Busy
	ctx = context.WithoutCancel(ctx)
	_ = s.o.DB.Write(ctx, func(tx *store.Tx) error {
		var err error
		switch {
		case notDispatched && retry:
			var ok bool
			// The revision goes back too: no run started under this claim,
			// and a review prepared while the slot waits stays valid.
			ok, err = execOne(ctx, tx, `UPDATE automation_schedules SET claim_id = NULL, claimed_at = NULL, last_status = ?, next_at = ?,
				revision = CASE WHEN revision = ? THEN ? ELSE revision END
				WHERE id = ? AND claim_id = ?`, StatusSkipped, r.NextAt, r.Revision+1, r.Revision, r.ID, claim)
			if err == nil && ok {
				s.retryMu.Lock()
				s.retries[r.ID] = retrySlot{at: r.NextAt, until: until}
				s.retryMu.Unlock()
			}
		case notDispatched && skip:
			// Capacity only skips this slot.
			_, err = execOne(ctx, tx, `UPDATE automation_schedules SET claim_id = NULL, claimed_at = NULL, last_status = ?
				WHERE id = ? AND claim_id = ?`, StatusSkipped, r.ID, claim)
		case notDispatched:
			_, err = execOne(ctx, tx, `UPDATE automation_schedules SET claim_id = NULL, claimed_at = NULL, last_status = ?,
				enabled = 0, revision = ? WHERE id = ? AND claim_id = ?`, StatusNeedsReview, r.Revision+2, r.ID, claim)
		default:
			// An ambiguous dispatch is never retried; the claim stays until
			// the stale-claim rule clears it.
			_, err = execOne(ctx, tx, `UPDATE automation_schedules SET enabled = 0, last_status = ?
				WHERE id = ? AND claim_id = ?`, StatusUnknown, r.ID, claim)
		}
		return err
	})
}

// transientFailure reports a failed approval check that says nothing
// about the approval: the tick ran out of time, or storage failed. The
// slot stays due and a later tick checks it again.
func transientFailure(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	if _, ok := errors.AsType[*storageError](err); ok {
		return true
	}
	return fault.Is(err, fault.StorageError)
}

// needsReview pauses a schedule whose approval failed.
func (s *Schedules) needsReview(ctx context.Context, r scheduleRow, revision, step int64) {
	ctx = context.WithoutCancel(ctx)
	_ = s.o.DB.Write(ctx, func(tx *store.Tx) error {
		_, err := execOne(ctx, tx, `UPDATE automation_schedules SET enabled = 0, last_status = ?, revision = ?
			WHERE id = ? AND revision = ?`, StatusNeedsReview, revision+step, r.ID, revision)
		return err
	})
}

// validateRun is the check of a dispatched run: the schedule still exists
// for the account, is enabled, has the revision and claim of the dispatch,
// and its approval holds.
func (s *Schedules) validateRun(ctx context.Context, userID int64, id string, revision int64, claim string) error {
	changed := fault.New(fault.PreviewChanged, "")
	var r scheduleRow
	err := s.o.DB.Read(ctx, func(tx *store.Tx) error {
		var err error
		r, err = s.ownedOne(ctx, tx, userID, id)
		return err
	})
	if err != nil {
		if fault.CodeOf(err) == fault.NotFound {
			return changed
		}
		return storageFault(err)
	}
	if !r.Enabled || r.Revision != revision || !r.ClaimID.Valid || r.ClaimID.String != claim {
		return changed
	}
	return s.validateApproval(ctx, userID, r.Approval)
}

// finish releases the claim of a run and records its status; a paused
// schedule keeps its status, an unknown outcome stays visible.
func (s *Schedules) finish(ctx context.Context, userID int64, id, claim, status string) {
	ctx = context.WithoutCancel(ctx)
	err := s.o.DB.Write(ctx, func(tx *store.Tx) error {
		_, err := execOne(ctx, tx, `UPDATE automation_schedules SET claim_id = NULL, claimed_at = NULL,
			last_status = CASE WHEN last_status = ? OR enabled = 0 THEN last_status ELSE ? END
			WHERE id = ? AND user_id = ? AND claim_id = ?`, StatusUnknown, status, id, userID, claim)
		return err
	})
	if err != nil {
		// The claim stays and is never replayed; the stale-claim rule
		// pauses the schedule with an unknown outcome.
		s.audit("AUTOMATION_SCHEDULE_FINALIZE_FAILED", userID)
	}
}

func newClaim() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
