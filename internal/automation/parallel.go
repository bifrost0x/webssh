package automation

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// budget is the output a run may still keep. One host at a time shares
// one budget in the order of the hosts, as before 3.4.3. Parallel hosts
// get equal shares, so what a host keeps does not depend on which host
// happens to finish first.
type budget struct {
	mu     sync.Mutex
	shared bool
	left   []int
}

func newBudget(total, targets, parallel int) *budget {
	targets = max(targets, 1)
	if parallel <= 1 || targets == 1 {
		return &budget{shared: true, left: []int{total}}
	}
	b := &budget{left: make([]int, targets)}
	for i := range b.left {
		b.left[i] = total / targets
	}
	return b
}

func (b *budget) slot(i int) int {
	if b.shared {
		return 0
	}
	return i
}

// remaining is what target i may still keep.
func (b *budget) remaining(i int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.left[b.slot(i)]
}

// spend takes n bytes kept by target i.
func (b *budget) spend(i, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.left[b.slot(i)] -= n
}

// schedule runs the hosts: up to MaxParallelHosts at a time in the order
// of the review, then the hosts that run this WebSSH, one at a time.
// Steps within a host stay sequential. A failed host of a runbook that
// stops on errors, a review that no longer holds or a stop of the run end
// the start of further hosts; hosts already working finish.
//
// A runbook that stops on errors runs the first host on its own (the
// canary) and the others only after it succeeded, so a change that fails
// reaches one host, not MaxParallelHosts. A host that runs this WebSSH is
// never the canary: it still comes last, unless it is the only host.
func (rs *runState) schedule() {
	targets := rs.j.frozen.Targets
	var normal, last []int
	for i := range targets {
		if rs.self[i] {
			last = append(last, i)
		} else {
			normal = append(normal, i)
		}
	}
	var (
		mu         sync.Mutex
		halted     bool
		haltReason *string
		started    = make([]bool, len(targets))
	)
	halt := func(reason *string) {
		mu.Lock()
		defer mu.Unlock()
		halted = true
		if reason == nil {
			return
		}
		haltReason = reason
		rs.a.update(func(r *Run) {
			for k := range r.Targets {
				if !started[k] && r.Targets[k].Status == StatusQueued {
					r.Targets[k].Status, r.Targets[k].Reason = StatusSkipped, new(*reason)
				}
			}
		})
	}
	stop := func() bool {
		mu.Lock()
		h := halted
		mu.Unlock()
		return h || rs.cancelled(true)
	}
	launch := func(i int) bool {
		mu.Lock()
		defer mu.Unlock()
		if halted {
			return false
		}
		started[i] = true
		return true
	}
	// work runs host i; false when the host turned out to run this
	// WebSSH and went back to the queue.
	work := func(i int) bool {
		out := rs.target(i)
		switch {
		case out.deferred:
			// Back in the queue under the lock: a halt in between sees
			// the host as not started and gives it its reason.
			mu.Lock()
			started[i] = false
			last = append(last, i)
			rs.a.update(func(r *Run) {
				r.Targets[i].Status = StatusQueued
				if halted && haltReason != nil {
					r.Targets[i].Status, r.Targets[i].Reason = StatusSkipped, new(*haltReason)
				}
			})
			mu.Unlock()
			rs.persist()
			return false
		case out.global:
			halt(out.skipped)
		case !out.ok && rs.j.frozen.Runbook.StopOnError:
			halt(out.skipped)
		}
		return true
	}
	pending := normal
	if rs.j.frozen.Runbook.StopOnError {
		for len(pending) > 1 && !stop() {
			i := pending[0]
			pending = pending[1:]
			if !launch(i) || work(i) {
				break
			}
		}
	}
	slots := make(chan struct{}, rs.s.o.MaxParallelHosts)
	var wg sync.WaitGroup
launching:
	for _, i := range pending {
		if stop() {
			break
		}
		select {
		case slots <- struct{}{}:
		case <-rs.a.ctx.Done():
			break launching
		}
		if stop() || !launch(i) {
			<-slots
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			work(i)
		})
	}
	wg.Wait()
	rs.exclusive = true
	slices.Sort(last)
	for _, i := range last {
		if stop() || !launch(i) {
			return
		}
		work(i)
	}
}

// selfTargets are the targets known to run this WebSSH: marked on the
// saved host (runs_webssh) or found by an earlier probe.
func (s *Service) selfTargets(ctx context.Context, userID int64, targets []Frozen) map[int]bool {
	found, err := s.selfHosts(ctx, userID)
	if err != nil {
		s.o.Logger.Warn("automation: hosts running WebSSH not read", "user_id", userID, "error", err)
	}
	out := map[int]bool{}
	for i, t := range targets {
		if selfHost(found, t.hop) {
			out[i] = true
		}
	}
	return out
}

// selfHost reports whether a saved host runs this WebSSH: marked so, or
// found by a fresh probe (selfHosts) that is newer than the last save
// of the host with the mark off. The probe of the current run counts on
// its own (probeSelf).
func selfHost(found map[string]time.Time, h hop) bool {
	switch string(member(h.Page, "runs_webssh")) {
	case "true":
		return true
	case "false":
		at, ok := found[h.ResourceID]
		saved, err := time.Parse("2006-01-02T15:04:05.999999-07:00", stringMember(h.Page, "updated_at"))
		return ok && err == nil && at.After(saved)
	}
	_, ok := found[h.ResourceID]
	return ok
}

func stringMember(m []pyjson.Member, name string) string {
	s, _ := pyString(member(m, name))
	return s
}

// withSelf adds the member runs_webssh to a displayed target that runs
// this WebSSH.
func withSelf(m []pyjson.Member, self bool) []pyjson.Member {
	if !self {
		return m
	}
	return append(m, pyjson.Member{Name: "runs_webssh", Value: jsonBool(true)})
}
