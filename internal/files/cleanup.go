package files

import (
	"context"
	"path"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
)

// Bounds of the cleanup of temporary files.
const (
	// cleanupTimeout bounds one cleanup run, all its requests together.
	cleanupTimeout = 30 * time.Second
	// maxCleanups is how many cleanup runs the process makes at once.
	maxCleanups = 4
	// maxLeftoverTargets bounds the targets with recorded leftovers.
	maxLeftoverTargets = 256
)

type leftoverKey struct {
	user   int64
	kind   Kind
	target string
}

type leftoverList struct {
	paths []string
	since time.Time
}

// cleaner is the cleanup state of a Registry.
type cleaner struct {
	wg       sync.WaitGroup
	sem      chan struct{}
	pending  map[leftoverKey]leftoverList // guarded by Registry.mu
	sweeping map[sourceKey]bool           // guarded by Registry.mu
}

// CloseSessionSources closes the sources on terminal sessions, held or
// not, while their connections are still up: at shutdown the terminals
// close their connections next, and a closing backend first deletes the
// temporary files of the writes it interrupts.
func (r *Registry) CloseSessionSources() {
	r.closeWhere(true, func(s *source) bool { return s.kind == SourceSFTPSession })
}

func keyOf(s *source) (leftoverKey, bool) {
	return leftoverKey{s.userID, s.desc.Kind, s.desc.Target}, s.desc.Target != ""
}

// keepLeftovers records the temporary files a closed backend could not
// delete, for the next source of the same user and target. Records older
// than StaleTempAge are dropped: the listing sweep finds those files.
func (r *Registry) keepLeftovers(s *source) {
	lr, ok := s.backend.(LeftoverReporter)
	key, named := keyOf(s)
	if !ok || !named {
		return
	}
	paths := lr.Leftovers()
	if len(paths) == 0 {
		return
	}
	now := r.opts.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cleanup.pending == nil {
		r.cleanup.pending = map[leftoverKey]leftoverList{}
	}
	for k, l := range r.cleanup.pending {
		if now.Sub(l.since) >= StaleTempAge {
			delete(r.cleanup.pending, k)
		}
	}
	l, known := r.cleanup.pending[key]
	if !known && len(r.cleanup.pending) >= maxLeftoverTargets {
		return
	}
	for _, p := range paths {
		if len(l.paths) < maxLeftovers {
			l.paths = append(l.paths, p)
		}
	}
	l.since = now
	r.cleanup.pending[key] = l
}

// cleanLeftoversLocked starts deleting the recorded leftovers of s's user
// and target on s, a fresh connection. It runs with r.mu held.
func (r *Registry) cleanLeftoversLocked(s *source) {
	key, named := keyOf(s)
	l, ok := r.cleanup.pending[key]
	if !named || !ok {
		return
	}
	delete(r.cleanup.pending, key)
	if r.opts.Now().Sub(l.since) >= StaleTempAge || !s.backend.Capabilities().Ops.Has(CapDelete) {
		return
	}
	s.holds++
	r.startCleanup(s, l.paths, false)
}

// sweepStale deletes, in the background, the temporary files among a
// page of the directory listing of p's source that were left unchanged
// for StaleTempAge. One sweep runs per source at a time.
func (r *Registry) sweepStale(p principal.Principal, sourceID string, entries []Entry) {
	paths := staleTemps(entries, r.opts.Now())
	if len(paths) == 0 {
		return
	}
	key := sourceKey{p.SessionID, sourceID}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sources[key]
	if !ok || s.userID != p.UserID || s.closing || s.closed || r.cleanup.sweeping[key] ||
		!s.backend.Capabilities().Ops.Has(CapDelete) {
		return
	}
	if r.cleanup.sweeping == nil {
		r.cleanup.sweeping = map[sourceKey]bool{}
	}
	r.cleanup.sweeping[key] = true
	s.holds++
	r.startCleanup(s, paths, true)
}

// startCleanup deletes paths on the held source s and ends the hold. It
// runs with r.mu held.
func (r *Registry) startCleanup(s *source, paths []string, stale bool) {
	if r.cleanup.sem == nil {
		r.cleanup.sem = make(chan struct{}, maxCleanups)
	}
	sem := r.cleanup.sem
	r.cleanup.wg.Go(func() {
		defer func() {
			if stale {
				r.mu.Lock()
				delete(r.cleanup.sweeping, s.key)
				r.mu.Unlock()
			}
			r.unhold(s)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-ctx.Done():
			return
		case <-s.gone:
			return
		}
		removed := 0
		for _, p := range paths {
			if r.removeTemp(ctx, s.backend, p, stale) {
				removed++
			}
		}
		if removed > 0 && r.opts.Logger != nil {
			r.opts.Logger.Info("removed left-over temporary files", "user_id", s.userID, "source_kind", string(s.desc.Kind),
				"count", removed, "stale", stale)
		}
	})
}

// removeTemp deletes p when it still is a regular file with the name of
// a temporary file, and, for the listing sweep, still left unchanged for
// StaleTempAge. Nothing else is ever deleted.
func (r *Registry) removeTemp(ctx context.Context, b Backend, p string, stale bool) bool {
	e, err := b.Stat(ctx, p, false)
	if err != nil || e.IsDir || e.IsSymlink || !IsTempName(path.Base(p)) {
		return false
	}
	if stale && (e.ModTime.IsZero() || r.opts.Now().Sub(e.ModTime) < StaleTempAge) {
		return false
	}
	return b.Remove(ctx, p, false, Budget{}) == nil
}
