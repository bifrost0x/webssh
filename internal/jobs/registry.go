package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

// Options configure a registry.
type Options struct {
	// Log receives job failures and the shutdown report; nil discards.
	Log *slog.Logger
	// Grace bounds Shutdown (DefaultShutdownGrace when zero, at most
	// MaxShutdownGrace).
	Grace time.Duration
	// Store keeps the job state across restarts; nil keeps it in memory.
	Store Store
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// MaxNameBytes bounds a job name.
const MaxNameBytes = 128

// saveTimeout bounds one write of the job state.
const saveTimeout = 10 * time.Second

// Registry owns the background jobs of the process. Register every job,
// then Start; Shutdown ends them. It is safe for concurrent use.
type Registry struct {
	log   *slog.Logger
	grace time.Duration
	store Store
	now   func() time.Time

	mu       sync.Mutex
	jobs     map[string]*job
	order    []string
	started  bool
	stopping bool
	stopped  bool
	stop     chan struct{} // closed when Shutdown begins
	// runs is the parent of every run; Shutdown and the end of the
	// context of Start cancel it.
	runs       context.Context
	cancelRuns context.CancelFunc

	wg       sync.WaitGroup // loops and runs
	shutdown sync.Once
	result   error
	done     chan struct{} // closed when Shutdown has finished
}

// job is one registered job. Its fields after fn are guarded by the
// registry's mu, except saveMu, which orders the writes of its record.
type job struct {
	name string
	spec Spec
	fn   Func
	wake chan struct{}

	saveMu sync.Mutex
	rec    Record
	next   time.Time          // next run; zero while a run is in progress
	cancel context.CancelFunc // of the run in progress; nil when idle
}

// New returns an empty registry.
func New(o Options) *Registry {
	r := &Registry{log: o.Log, grace: o.Grace, store: o.Store, now: o.Now,
		jobs: map[string]*job{}, stop: make(chan struct{}), done: make(chan struct{})}
	if r.log == nil {
		r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if r.grace <= 0 {
		r.grace = DefaultShutdownGrace
	}
	r.grace = min(r.grace, MaxShutdownGrace)
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// Register adds a job before Start. Names are unique.
func (r *Registry) Register(name string, s Spec, fn Func) error {
	if name == "" || len(name) > MaxNameBytes || fn == nil {
		return errors.New("jobs: a job needs a name of at most 128 bytes and a function")
	}
	if s.Every < time.Second || s.Timeout < 0 {
		return fmt.Errorf("jobs: %s: invalid spec", name)
	}
	j := &job{name: name, spec: s, fn: fn, wake: make(chan struct{}, 1), rec: Record{Name: name}}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started || r.stopping {
		return fmt.Errorf("jobs: %s: registered after start", name)
	}
	if _, dup := r.jobs[name]; dup {
		return fmt.Errorf("jobs: %s: registered twice", name)
	}
	r.jobs[name] = j
	r.order = append(r.order, name)
	return nil
}

// Start loads the stored state and starts the jobs. Runs that were
// claimed and never ended (a crash) are reported as interrupted and not
// repeated; a job whose run fell due while the process was down runs
// once. When ctx ends, every run is cancelled at once; Shutdown is the
// graceful end.
//
// Without its stored state the registry does not start (fail closed: an
// interrupted run might be repeated); the error is logged.
func (r *Registry) Start(ctx context.Context) {
	var stored []Record
	if r.store != nil {
		var err error
		if stored, err = r.store.Load(ctx); err != nil {
			r.log.Error("background jobs not started: their state cannot be read", "err", err)
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started || r.stopping {
		r.log.Error("background jobs started twice")
		return
	}
	r.started = true
	r.runs, r.cancelRuns = context.WithCancel(context.WithoutCancel(ctx))
	byName := map[string]Record{}
	for _, rec := range stored {
		byName[rec.Name] = rec
	}
	now := r.now()
	var dirty []*job
	for _, name := range r.order {
		j := r.jobs[name]
		if rec, ok := byName[name]; ok && !j.spec.InMemory {
			j.rec = rec
			if rec.Running > 0 {
				r.log.Warn("background job was interrupted by a restart and is not repeated", "job", name, "runs", rec.Running)
				j.rec.Running, j.rec.LastErr = 0, true
				dirty = append(dirty, j)
			}
		}
		j.next = firstRun(j, now)
	}
	for _, j := range dirty {
		r.wg.Go(func() { r.persist(j) })
	}
	for _, name := range r.order {
		j := r.jobs[name]
		r.wg.Go(func() { r.loop(j) })
	}
	context.AfterFunc(ctx, r.cancelRuns)
}

// firstRun is the first run after a start: one interval after the stored
// last run, or one interval from now for a job that never ran or whose
// last run lies in the future (the clock went back since).
func firstRun(j *job, now time.Time) time.Time {
	last := j.rec.LastEnd
	if j.rec.LastRun.After(last) {
		last = j.rec.LastRun // interrupted: count from its start
	}
	if last.IsZero() || last.After(now) {
		return now.Add(j.spec.Every)
	}
	return last.Add(j.spec.Every)
}

// List returns the jobs in registration order.
func (r *Registry) List() []Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Info, 0, len(r.order))
	for _, name := range r.order {
		j := r.jobs[name]
		state, runs := Idle, 0
		if j.cancel != nil {
			state, runs = Running, 1
		}
		if r.stopped {
			state = Stopped
		}
		out = append(out, Info{Name: name, State: state, Runs: runs, LastRun: j.rec.LastRun,
			LastErr: j.rec.LastErr, NextRun: j.next})
	}
	return out
}

func (j *job) signal() {
	select {
	case j.wake <- struct{}{}:
	default:
	}
}

// save writes one record, bounded in time.
func (r *Registry) save(ctx context.Context, rec Record) error {
	if r.store == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	return r.store.Save(ctx, rec)
}

// persist writes the current record of j; a failure is logged, the state
// in memory stays authoritative until the next write.
func (r *Registry) persist(j *job) {
	if j.spec.InMemory {
		return
	}
	j.saveMu.Lock()
	defer j.saveMu.Unlock()
	r.mu.Lock()
	rec := j.rec
	r.mu.Unlock()
	if err := r.save(context.Background(), rec); err != nil {
		r.log.Error("background job state not saved", "job", j.name, "err", err)
	}
}
