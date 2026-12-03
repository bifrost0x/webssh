package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrNotStopped reports jobs that did not end within the grace; the
// error text names them.
var ErrNotStopped = errors.New("jobs: not stopped within the shutdown grace")

// Shutdown stops new runs, cancels the runs in progress and waits for
// them, bounded by the grace and by ctx. Runs that did not end stay
// claimed in the store and count as interrupted at the next start. Later
// calls wait for the first one and return its result.
func (r *Registry) Shutdown(ctx context.Context) error {
	r.shutdown.Do(func() {
		r.result = r.shutdownOnce(ctx)
		close(r.done)
	})
	select {
	case <-r.done:
		return r.result
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Registry) shutdownOnce(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, r.grace)
	defer cancel()
	r.mu.Lock()
	r.stopping = true
	close(r.stop)
	started := r.started
	r.mu.Unlock()
	if started {
		r.cancelRuns()
	}
	wait(ctx, r.wg.Wait)

	r.mu.Lock()
	r.stopped = true
	var left []string
	for _, name := range r.order {
		if r.jobs[name].cancel != nil {
			left = append(left, name)
		}
	}
	r.mu.Unlock()
	if len(left) > 0 {
		r.log.Error("background work did not stop within the shutdown grace", "grace", r.grace, "remaining", left)
		return fmt.Errorf("%w: %s", ErrNotStopped, strings.Join(left, ", "))
	}
	r.log.Info("background jobs stopped")
	return nil
}

// wait runs fn until it returns or ctx ends. A goroutine left by an
// expired wait ends with fn.
func wait(ctx context.Context, fn func()) {
	done := make(chan struct{})
	go func() {
		fn()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
