package automation

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// reconciler keeps one collection pass at a time and lets a stop after a
// restart interrupt a pass that waits, so the stop reaches the host at
// once instead of at the next pass.
type reconciler struct {
	mu      sync.Mutex // held for the length of a pass
	passMu  sync.Mutex
	cancel  context.CancelFunc // of the running pass, nil when none runs
	again   atomic.Bool        // a pass is wanted after the running one
	kicking atomic.Bool        // a kicked pass is started or waiting
}

// collectionWait bounds how long a collection waits for the background
// job and SSH session of the user's quota, held by the user's own runs
// or by the collection of another host.
const collectionWait = 60 * time.Second

// Reconcile collects the jobs whose outcome is still open: steps of runs
// that a restart of WebSSH or a lost connection interrupted. It signs in
// to the host the run used, with the saved host as it is now and only
// while it still has the endpoint of the run and the account exists (for
// a locked account only to end the job), ends a job the user stopped,
// waits a bounded time for a job that still runs, writes the outcome into
// the run record marked as recovered and removes the job from the host.
// The hosts are collected in parallel, at most MaxParallelHosts at a
// time. It returns the number of jobs still open. Call it after the start
// and then periodically; Kick starts a pass at once.
//
// A collection takes one background job and one SSH session of the
// user's quota while it is connected; while they are in use it waits up
// to collectionWait, then leaves the job for the next pass.
func (s *Service) Reconcile(ctx context.Context) int {
	s.rec.mu.Lock()
	defer s.rec.mu.Unlock()
	for {
		pass, cancel := context.WithCancel(ctx)
		s.rec.passMu.Lock()
		s.rec.cancel = cancel
		s.rec.passMu.Unlock()
		n := s.reconcilePass(pass)
		s.rec.passMu.Lock()
		s.rec.cancel = nil
		s.rec.passMu.Unlock()
		cancel()
		if ctx.Err() != nil || !s.rec.again.Swap(false) {
			return n
		}
	}
}

// Kick asks for a pass now: a running pass is interrupted (open jobs stay
// open, nothing is lost) and run again; otherwise a pass starts.
func (s *Service) Kick() {
	s.rec.again.Store(true)
	s.rec.passMu.Lock()
	cancel := s.rec.cancel
	s.rec.passMu.Unlock()
	if cancel != nil {
		cancel()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || !s.rec.kicking.CompareAndSwap(false, true) {
		return
	}
	s.work.Go(func() {
		defer s.rec.kicking.Store(false)
		s.rec.again.Store(false)
		ctx, cancel := context.WithTimeout(s.life, recoverWait+collectionWait+2*time.Minute)
		defer cancel()
		s.Reconcile(ctx)
	})
}

func (s *Service) reconcilePass(ctx context.Context) int {
	if err := s.tidyJobs(ctx); err != nil {
		s.o.Logger.Warn("automation: jobs database not tidied", "error", err)
	}
	rows, err := s.openJobs(ctx)
	if err != nil {
		s.o.Logger.Warn("automation: open jobs not read", "error", err)
		return 0
	}
	var groups [][]jobRow
	for len(rows) > 0 {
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
		groups = append(groups, group)
	}
	var pending atomic.Int64
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(1, s.o.MaxParallelHosts))
	for _, g := range groups {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			pending.Add(int64(len(g)))
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			pending.Add(int64(s.reconcileHost(ctx, g)))
		})
	}
	wg.Wait()
	return int(pending.Load())
}

// reserveCollection reserves the background job and the SSH session of a
// collection together, waiting while either is in use. It never holds one
// while it waits for the other, so collections of several hosts cannot
// block each other.
func (s *Service) reserveCollection(ctx context.Context, userID int64) (func(), error) {
	deadline := time.Now().Add(collectionWait)
	for {
		releaseJob, err := s.o.Quotas.Reserve(ctx, "background_job", userID, 1)
		if err == nil {
			releaseSession, err2 := s.o.Quotas.Reserve(ctx, "ssh_session", userID, 1)
			if err2 == nil {
				return func() { releaseSession(); releaseJob() }, nil
			}
			releaseJob()
			err = err2
		}
		if fault.CodeOf(err) != fault.Busy || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
