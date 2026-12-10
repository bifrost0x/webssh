package jobs

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"
)

// loop is the one owner of a job: it starts its runs until Shutdown
// begins.
func (r *Registry) loop(j *job) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		wait, ok := r.step(j)
		if !ok {
			return
		}
		if wait < 0 {
			continue
		}
		timer.Reset(wait)
		select {
		case <-r.stop:
			return
		case <-j.wake:
		case <-timer.C:
		}
	}
}

// never is the wait of a job with nothing due (a run in progress).
const never = 24 * time.Hour

// step starts what is due. It returns how long to wait before the next
// step (negative: step again at once) and false once Shutdown began.
func (r *Registry) step(j *job) (time.Duration, bool) {
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return 0, false
	}
	now := r.now()
	switch {
	case !j.next.IsZero() && !now.Before(j.next):
		r.mu.Unlock()
		r.claim(j)
		return -1, true
	case !j.next.IsZero():
		wait := j.next.Sub(now)
		r.mu.Unlock()
		return min(wait, never), true
	}
	r.mu.Unlock()
	return never, true
}

// claim records a run as started before it starts, so that it runs at
// most once; a run whose claim cannot be written does not run and the
// job is due again one interval later.
func (r *Registry) claim(j *job) {
	j.saveMu.Lock()
	r.mu.Lock()
	now := r.now()
	rec := j.rec
	rec.Running++
	rec.LastRun = now
	r.mu.Unlock()
	var err error
	if !j.spec.InMemory {
		err = r.save(context.Background(), rec)
	}
	r.mu.Lock()
	started := false
	switch {
	case err != nil:
		r.log.Error("background job run skipped: its start could not be recorded", "job", j.name, "err", err)
		j.rec.LastErr = true
	case r.stopping:
	default:
		j.rec.Running++
		j.rec.LastRun = now
		r.start(j)
		started = true
	}
	j.next = time.Time{}
	if !started {
		j.next = now.Add(j.spec.Every)
	}
	r.mu.Unlock()
	j.saveMu.Unlock()
	if !started {
		// The stored claim did not become a run; store what is true.
		r.persist(j)
	}
}

// start runs j in a goroutine of the registry; r.mu is held.
func (r *Registry) start(j *job) {
	var ctx context.Context
	var cancel context.CancelFunc
	// Only one context per run: one that is never cancelled stays
	// registered under r.runs until the process ends.
	if j.spec.Timeout > 0 {
		ctx, cancel = context.WithTimeout(r.runs, j.spec.Timeout)
	} else {
		ctx, cancel = context.WithCancel(r.runs)
	}
	j.cancel = cancel
	r.wg.Go(func() {
		err := call(ctx, j.fn)
		cancel()
		r.finish(j, err)
	})
}

// call runs fn; a panic ends the run with an error instead of the
// process, and its stack goes to the log.
func call(ctx context.Context, fn Func) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("jobs: run panicked: %T\n%s", p, debug.Stack())
		}
	}()
	return fn(ctx)
}

func (r *Registry) finish(j *job, err error) {
	r.mu.Lock()
	now := r.now()
	j.cancel = nil
	j.rec.Running = max(j.rec.Running-1, 0)
	j.rec.LastEnd = now
	j.rec.LastErr = err != nil
	j.next = now.Add(j.spec.Every)
	r.mu.Unlock()
	if err != nil {
		r.log.Warn("background job failed", "job", j.name, "err", err)
	}
	r.persist(j)
	j.signal()
}
