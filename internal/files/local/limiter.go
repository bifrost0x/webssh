package local

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// limiter runs the file system calls of one configured source. A call
// on a network mount whose server stopped answering blocks in the kernel
// and cannot be interrupted; Go then parks an OS thread on it. The
// limiter keeps that bounded: at most max calls run at a time on the
// source, across all users and sessions, and a caller waits at most the
// operation timeout for its call. A call that outlives its caller keeps
// its slot until the kernel returns, so a hanging mount holds at most max
// threads, and later callers fail fast with a timeout instead of piling
// up threads.
type limiter struct {
	slots   chan struct{}
	timeout time.Duration
	// stuck counts calls that outlived their caller and are still in the
	// kernel: the admin status shows the source as not responding.
	stuck atomic.Int64

	// running holds one channel per call that outlived its caller; it is
	// closed when that call returns. A close of a file waits for the calls
	// that were already abandoned, since one of them may still read the
	// descriptor (cleanup).
	runningMu sync.Mutex
	running   map[chan struct{}]struct{}
	// deferred holds the cleanups that wait for abandoned calls, in
	// order; draining is true while one goroutine works through them.
	deferred []deferredCleanup
	draining bool
}

type deferredCleanup struct {
	wait []chan struct{}
	fn   func() error
}

func newLimiter(maxOps int, timeout time.Duration) *limiter {
	return &limiter{slots: make(chan struct{}, maxOps), timeout: timeout}
}

var errNotResponding = fault.New(fault.FileTimeout, msgNotResponding)

// call runs fn in its own goroutine within a slot and returns its result,
// or a timeout once ctx ends or the operation timeout passes. When the
// caller has gone, discard receives a successful late result (an open
// file), so nothing leaks.
func call[T any](ctx context.Context, l *limiter, fn func() (T, error), discard func(T)) (T, error) {
	return callFor(ctx, l, l.timeout, fn, discard)
}

// callFor is call with its own time limit, for a call whose duration grows
// with the data it handles (the final fsync of a large upload).
func callFor[T any](ctx context.Context, l *limiter, limit time.Duration, fn func() (T, error), discard func(T)) (T, error) {
	if l.backlogged() {
		var zero T
		return zero, errNotResponding
	}
	return run(ctx, l, limit, fn, discard)
}

// run is callFor without the backlog check, which a queued close must
// not meet.
func run[T any](ctx context.Context, l *limiter, limit time.Duration, fn func() (T, error), discard func(T)) (T, error) {
	var zero T
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	// A select picks at random among ready cases, so a caller that is
	// already gone is turned away before it competes for a slot, and once
	// more after it got one.
	if ctx.Err() != nil {
		return zero, waitErr(ctx)
	}
	select {
	case l.slots <- struct{}{}:
	case <-ctx.Done():
		return zero, waitErr(ctx)
	}
	if ctx.Err() != nil {
		<-l.slots
		return zero, waitErr(ctx)
	}
	type result struct {
		v   T
		err error
	}
	var (
		mu        sync.Mutex
		abandoned bool
		finished  chan struct{}
		done      = make(chan result, 1)
	)
	go func() {
		v, err := fn()
		mu.Lock()
		if !abandoned {
			<-l.slots
			done <- result{v, err}
			mu.Unlock()
			return
		}
		mu.Unlock()
		// The cleanup of a late result (a close, an unlink) can hang on
		// the same mount: it keeps the slot and counts as hanging until
		// it returns.
		if err == nil && discard != nil {
			discard(v)
		}
		l.stuck.Add(-1)
		l.release(finished)
		<-l.slots
	}()
	select {
	case r := <-done:
		return r.v, r.err
	case <-ctx.Done():
	}
	mu.Lock()
	defer mu.Unlock()
	select {
	case r := <-done:
		return r.v, r.err
	default:
	}
	abandoned = true
	finished = l.track()
	l.stuck.Add(1)
	return zero, stillRunning{waitErr(ctx)}
}

// stillRunning is the end of a wait for a call that had started and is
// still running: whether a change it makes takes effect is unknown
// (mapMutationErr).
type stillRunning struct{ error }

func (e stillRunning) Unwrap() error { return e.error }

// do is call without a result.
func do(ctx context.Context, l *limiter, fn func() error) error {
	_, err := call(ctx, l, func() (struct{}, error) { return struct{}{}, fn() }, nil)
	return err
}

// cleanup runs fn, a close or an unlink that must not be dropped, within
// a slot: now when one frees up within the operation timeout, otherwise
// in the background as soon as one does. A call that started and timed
// out goes on by itself.
//
// While calls that outlived their caller still run, the cleanup waits
// for them in a queue that one goroutine per source works through. A
// call that never returns (a hard mount whose server is gone) then holds
// back the closes queued after it, but not a goroutine for each: closing
// earlier is unsafe, as the call may still use the descriptor's number.
func cleanup(l *limiter, fn func() error) {
	l.runningMu.Lock()
	if len(l.running) == 0 {
		l.runningMu.Unlock()
		cleanupNow(l, fn)
		return
	}
	wait := make([]chan struct{}, 0, len(l.running))
	for ch := range l.running {
		wait = append(wait, ch)
	}
	l.deferred = append(l.deferred, deferredCleanup{wait: wait, fn: fn})
	start := !l.draining
	l.draining = true
	l.runningMu.Unlock()
	if start {
		go l.drain()
	}
}

// drain runs the queued cleanups in order. Each waits for the calls that
// ran when it was queued. A later entry waits at least for those calls of
// an earlier one that were still running, so it is never ready first and
// the order costs no time.
func (l *limiter) drain() {
	for {
		l.runningMu.Lock()
		if len(l.deferred) == 0 {
			l.draining = false
			l.deferred = nil
			l.runningMu.Unlock()
			return
		}
		// The entry stays queued until its close ran, so it counts
		// against maxDeferredCleanups while it waits.
		next := l.deferred[0]
		l.runningMu.Unlock()
		for _, ch := range next.wait {
			<-ch
		}
		cleanupNow(l, next.fn)
		l.runningMu.Lock()
		l.deferred[0] = deferredCleanup{}
		l.deferred = l.deferred[1:]
		l.runningMu.Unlock()
	}
}

func cleanupNow(l *limiter, fn func() error) {
	_, err := run(context.Background(), l, l.timeout, func() (struct{}, error) { return struct{}{}, fn() }, nil)
	if _, started := errors.AsType[stillRunning](err); started || !errors.Is(err, errNotResponding) {
		return
	}
	go func() {
		l.slots <- struct{}{}
		defer func() { <-l.slots }()
		_ = fn()
	}()
}

// maxDeferredCleanups bounds the closes that wait for calls that outlived
// their caller. A call that never returns holds every close queued after
// it, each with a descriptor; once this many wait, the source takes no new
// calls (each could open another one) and answers as not responding.
const maxDeferredCleanups = 256

func (l *limiter) backlogged() bool {
	l.runningMu.Lock()
	defer l.runningMu.Unlock()
	return len(l.deferred) >= maxDeferredCleanups
}

func (l *limiter) track() chan struct{} {
	ch := make(chan struct{})
	l.runningMu.Lock()
	if l.running == nil {
		l.running = make(map[chan struct{}]struct{})
	}
	l.running[ch] = struct{}{}
	l.runningMu.Unlock()
	return ch
}

func (l *limiter) release(ch chan struct{}) {
	l.runningMu.Lock()
	delete(l.running, ch)
	l.runningMu.Unlock()
	close(ch)
}

// abandoned returns the calls that outlived their caller and still run.
func (l *limiter) abandoned() []chan struct{} {
	l.runningMu.Lock()
	defer l.runningMu.Unlock()
	out := make([]chan struct{}, 0, len(l.running))
	for ch := range l.running {
		out = append(out, ch)
	}
	return out
}

// waitErr classifies the end of a wait: the caller's cancellation, or a
// file system that did not answer in time.
func waitErr(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), context.Canceled) {
		return fault.Wrap(fault.FileCancelled, ctx.Err(), "")
	}
	return errNotResponding
}
