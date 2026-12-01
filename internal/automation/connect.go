package automation

import (
	"context"
	"sync"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// connect opens the connection of target i through its jump host with
// the reviewed sign-in of each hop. The saved host must still resolve to
// the reviewed endpoint. cleanup is the connection that ends or collects
// a job after the run was stopped: it skips the stop check, but the
// review must still hold before a saved password is sent. A queued
// target becomes running once it has an SSH session of the user's quota;
// while it waits for one, the record says so.
func (rs *runState) connect(ctx context.Context, i int, f Frozen, password, routePassword string, cleanup bool) (Conn, error) {
	s := rs.s
	if !cleanup {
		var done func()
		ctx, done = rs.watch(ctx)
		defer done()
	}
	if !cleanup && rs.cancelled(true) {
		return nil, Fail("cancelled")
	}
	release, err := rs.reserveSession(ctx, func() { rs.a.update(func(r *Run) { r.Targets[i].Waiting = true }) })
	started := false
	rs.a.update(func(r *Run) {
		t := &r.Targets[i]
		t.Waiting = false
		if err == nil && t.Status == StatusQueued {
			t.Status, started = StatusRunning, true
		}
	})
	if started {
		rs.persist()
	}
	if err != nil {
		return nil, err
	}
	conn, err := dialTarget(ctx, s, rs.j.userID, f, rs.auth(&f.hop, password, &bindingGuard{rs: rs, cleanup: cleanup}),
		rs.authRoute(f.Route, routePassword, &bindingGuard{rs: rs, cleanup: cleanup}),
		func() bool { return !cleanup && rs.cancelled(true) })
	if err != nil {
		release()
		return nil, err
	}
	return &releasing{Conn: conn, release: release}, nil
}

// dialTarget resolves the saved host, checks it against the frozen
// target and dials it within connectTimeout.
func dialTarget(ctx context.Context, s *Service, userID int64, f Frozen, auth client.Auth, routeAuth *client.Auth, stopped func() bool) (Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	t, err := s.o.Resolver.Resolve(ctx, userID, f.ResourceID)
	if err != nil {
		return nil, Fail("preview_changed")
	}
	if t.Proxy != nil || t.Variant != nil || len(t.Jumps) > 1 || (len(t.Jumps) == 1) != (f.Route != nil) ||
		!sameHop(t.Hop, &f.hop) || (f.Route != nil && !sameHop(t.Jumps[0], f.Route)) {
		return nil, Fail("preview_changed")
	}
	t.Hop.Auth = auth
	if f.Route != nil && routeAuth != nil {
		t.Jumps[0].Auth = *routeAuth
	}
	if stopped() {
		return nil, Fail("cancelled")
	}
	return s.o.Dialer.Dial(client.ForAutomation(ctx), t, Unattended{})
}

// reserveSession takes an SSH session of the user's quota. While another
// host of this run holds a session or is taking one, a refusal waits for
// a change, so parallel hosts never fail on a quota a sequential run
// would not hit. waiting, when set, is called before each such wait.
func (rs *runState) reserveSession(ctx context.Context, waiting func()) (func(), error) {
	for {
		rs.sessMu.Lock()
		rs.trying++
		gen := rs.gen
		rs.sessMu.Unlock()
		release, err := rs.s.o.Quotas.Reserve(ctx, "ssh_session", rs.j.userID, 1)
		rs.sessMu.Lock()
		rs.trying--
		if err == nil {
			rs.held++
			rs.sessMu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					release()
					rs.sessMu.Lock()
					rs.held--
					rs.sessionsChanged()
					rs.sessMu.Unlock()
				})
			}, nil
		}
		rs.sessionsChanged()
		// gen moved by one for this failure; more means another host gave
		// a session back or failed meanwhile.
		others, moved, changed := rs.held+rs.trying, rs.gen > gen+1, rs.changed
		rs.sessMu.Unlock()
		if !fault.Is(err, fault.Busy) {
			return nil, err
		}
		if moved {
			continue
		}
		if others == 0 {
			return nil, err
		}
		if waiting != nil {
			waiting()
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// sessionsChanged wakes the hosts that wait for a session; rs.sessMu is
// held.
func (rs *runState) sessionsChanged() {
	rs.gen++
	close(rs.changed)
	rs.changed = make(chan struct{})
}

// releasing gives the session quota back when the connection closes.
type releasing struct {
	Conn
	release func()
	once    sync.Once
}

func (r *releasing) Close() error {
	err := r.Conn.Close()
	r.once.Do(r.release)
	return err
}

func sameHop(h client.Hop, f *hop) bool {
	// Widened, not narrowed: a stored port outside int's range never
	// matches.
	return int64(h.Port) == f.Port && h.User == f.Username && h.Host == f.Host
}

func (rs *runState) auth(h *hop, password string, guard client.PasswordGuard) client.Auth {
	return authFor(h, password, guard)
}

// authFor is the sign-in of a hop: its stored key or its saved password,
// sent only after guard agrees.
func authFor(h *hop, password string, guard client.PasswordGuard) client.Auth {
	if h.AuthType == "key" {
		return client.Auth{KeyID: h.KeyID}
	}
	return client.Auth{Password: password, Guard: guard}
}

func (rs *runState) authRoute(h *hop, password string, guard client.PasswordGuard) *client.Auth {
	if h == nil {
		return nil
	}
	a := rs.auth(h, password, guard)
	return &a
}

// bindingGuard re-checks the review right before a saved password is
// sent: a host-key or banner wait may outlive the assignment.
type bindingGuard struct {
	rs      *runState
	cleanup bool
}

func (g *bindingGuard) Check(ctx context.Context) error {
	if !g.cleanup && g.rs.cancelled(true) {
		return Fail("cancelled")
	}
	return g.rs.s.validate(ctx, g.rs.j.userID, g.rs.j.frozen)
}

// Unattended is the interaction of a run: a host key without trust is
// refused, a pre-authentication banner is accepted without a prompt, as
// the automation of the Python release never asked.
type Unattended struct{}

// HostKey refuses: automation never trusts on first use.
func (Unattended) HostKey(context.Context, client.HostKeyPrompt) (bool, error) { return false, nil }

// Banner accepts the banner.
func (Unattended) Banner(context.Context, client.BannerPrompt) (bool, error) { return true, nil }
