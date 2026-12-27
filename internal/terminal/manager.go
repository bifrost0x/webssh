package terminal

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
)

// Deps are the collaborators of the terminal. Shells and Log are required.
type Deps struct {
	Shells Shells
	// Profiles resolves saved hosts; without it terminal.open with a
	// profile_id answers not_available.
	Profiles Profiles
	// Routes resolves saved jump hosts and SOCKS5 proxies of a connection
	// typed by hand; without it such a connection answers
	// not_available.
	Routes SavedRoutes
	// Passwords provides saved passwords; without it a request for one
	// answers not_available.
	Passwords SavedPasswords
	Log       *slog.Logger
	// Connections, DB and TmuxEnabled run persistent tmux sessions; while
	// one of them is missing, or TmuxEnabled reports the runtime switch
	// tmux_enabled off or fails to read it, use_tmux opens the login shell.
	Connections Connections
	DB          *store.DB
	TmuxEnabled func(context.Context) (bool, error)
	// Audit records security events of the terminal in the audit log, such
	// as a tmux session that may still run after its end was asked for.
	// Optional: without it they go to Log only.
	Audit Auditor
	// Quotas bounds the SSH sessions (QUOTA_SSH_SESSION_*); required.
	Quotas Quotas
	// Variants connects SSH gateway selectors and Tailscale SSH hosts;
	// without it they answer not_available.
	Variants Variants
	// GatewayTmuxName names the tmux session of an SSH gateway terminal
	// (gateway.TmuxName); without it such a session gets the ordinary
	// name scheme.
	GatewayTmuxName func(prefix, host string, port int, selector string, userID int64) (string, error)
	// Commands resolves the command and command-set modes of the
	// post-connect behaviour; without it they answer
	// not_available. Free text needs nothing.
	Commands Commands
	// Herdr grants the Herdr overview and session mode; without it no
	// session gets either and use_herdr opens the login shell.
	Herdr HerdrGrants
	// Guests allows the containers of a Proxmox host; without it they
	// answer not_available.
	Guests GuestHosts
	// Shared opens the hosts other accounts share; without it they answer
	// not_available.
	Shared SharedHosts
	// RouteRestricted reports whether the network policy refuses an open
	// route now (netpolicy.Policy.OpenRouteRestricted while the tailnet
	// rule applies). It decides a terminal.open that was under way while
	// CloseRestrictedRoutes ran; without it such an attempt is refused.
	RouteRestricted func(context.Context, client.Route) bool
	// TailscaleAllowed reports whether an account may use Tailscale SSH
	// now (tailscale.Policy.UserMayUse). terminal.attach re-checks it for a
	// Tailscale SSH session; without it such a session cannot be attached.
	TailscaleAllowed func(principal.Principal) bool
}

// Auditor writes security events (provided by internal/audit).
type Auditor interface {
	Security(event string, kv ...any)
	SecurityWarning(event string, kv ...any)
}

// Manager owns every terminal session of the process. The composition
// root mounts Routes on the realtime endpoint and installs HandleBinary,
// the manager as Restorer, Keepalive with OnKeepalive, PeerClosed with
// OnClose and Revoked as a subscriber of session revocations.
type Manager struct {
	cfg      Config
	shells   Shells
	profiles Profiles
	routes   SavedRoutes
	saved    SavedPasswords
	variants Variants
	commands Commands
	herdr    HerdrGrants
	guests   GuestHosts
	shared   SharedHosts
	log      *slog.Logger
	now      func() time.Time

	store       persistent
	dialHost    func(ctx context.Context, t client.Target, ix client.Interaction) (remoteHost, error)
	tmuxEnabled func(context.Context) (bool, error)
	audit       Auditor
	fileSources FileSources

	gatewayTmuxName func(prefix, host string, port int, selector string, userID int64) (string, error)
	routeRestricted func(context.Context, client.Route) bool
	tsAllowed       func(principal.Principal) bool

	flow    *ledger
	input   *inputBudget
	quota   *sessionQuota
	prompts *prompts

	mu       sync.Mutex
	sessions map[string]*Session
	peers    map[uint64]*peerState
	attempts map[attemptKey]*attempt
	revoked  map[int64]uint64 // revocation generation per user
	// recording names the owner of each session whose tmux row is written
	// but which is not registered yet.
	recording map[string]int64
	settling  map[string]settling
	// tailnetPass counts the CloseRestrictedRoutes passes.
	tailnetPass uint64
	closing     bool // Shutdown began: no new attempts or sessions
	stopping    bool // goroutines are being waited for

	wg   sync.WaitGroup
	stop chan struct{}
	once sync.Once
}

// New validates the dependencies and starts the sweeper of idle sessions
// and stalled streams. Stop it with Shutdown.
func New(cfg Config, deps Deps) (*Manager, error) {
	if deps.Shells == nil || deps.Log == nil || deps.Quotas == nil {
		return nil, errors.New("terminal: shells, logger and quotas are required")
	}
	cfg.defaults()
	m := &Manager{
		cfg: cfg, shells: deps.Shells, profiles: deps.Profiles, routes: deps.Routes, saved: deps.Passwords, variants: deps.Variants, log: deps.Log, now: time.Now,
		flow: newLedger(cfg.Flow), input: newInputBudget(cfg.Input),
		quota:    &sessionQuota{policy: deps.Quotas},
		prompts:  newPrompts(cfg.MaxPrompts),
		sessions: map[string]*Session{}, peers: map[uint64]*peerState{}, attempts: map[attemptKey]*attempt{}, revoked: map[int64]uint64{}, recording: map[string]int64{}, settling: map[string]settling{},
		stop:  make(chan struct{}),
		store: persistent{db: deps.DB}, tmuxEnabled: deps.TmuxEnabled, audit: deps.Audit,
		commands: deps.Commands, herdr: deps.Herdr, guests: deps.Guests, shared: deps.Shared, gatewayTmuxName: deps.GatewayTmuxName,
		routeRestricted: deps.RouteRestricted, tsAllowed: deps.TailscaleAllowed,
	}
	if cfg.clock != nil {
		m.now = cfg.clock
	}
	if deps.Connections != nil {
		m.dialHost = func(ctx context.Context, t client.Target, ix client.Interaction) (remoteHost, error) {
			c, err := deps.Connections.Dial(ctx, t, ix)
			if err != nil {
				return nil, err
			}
			return connHost{c}, nil
		}
	}
	m.wg.Go(m.sweep)
	return m, nil
}

// spawn runs f in a goroutine the manager waits for in Shutdown. After
// Shutdown began, f runs in the caller, so no goroutine starts once the
// wait is under way.
func (m *Manager) spawn(f func()) {
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		f()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		f()
	}()
}

// lookup returns a live session of owner. Sessions of other users are
// reported as missing.
func (m *Manager) lookup(owner int64, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || s.owner != owner {
		return nil, fault.New(fault.NotFound, "Session not found.")
	}
	return s, nil
}

// sessionsOf lists the live sessions of owner, oldest first.
func (m *Manager) sessionsOf(owner int64) []*Session {
	m.mu.Lock()
	list := make([]*Session, 0, 4)
	for _, s := range m.sessions {
		if s.owner == owner {
			list = append(list, s)
		}
	}
	m.mu.Unlock()
	slices.SortFunc(list, func(a, b *Session) int { return a.created.Compare(b.created) })
	return list
}

func (m *Manager) remove(s *Session) {
	m.mu.Lock()
	if m.sessions[s.id] == s {
		delete(m.sessions, s.id)
	}
	m.mu.Unlock()
	m.input.forget(s.id)
}

// Restorable lists the sessions of p for hello, so a reloaded page can
// attach to them (realtime.Restorer).
func (m *Manager) Restorable(_ context.Context, p principal.Principal) ([]protocol.SessionInfo, error) {
	list := m.sessionsOf(p.UserID)
	out := make([]protocol.SessionInfo, 0, len(list))
	for _, s := range list {
		if info, ok := s.snapshot(); ok {
			out = append(out, m.withFileSource(p, info))
		}
	}
	return out, nil
}

// Keepalive records activity for every session of the peer's user, as
// the keep_alive event of the Python release did. It runs on the read
// loop and only takes short locks.
func (m *Manager) Keepalive(peer protocol.Peer) {
	now := m.now()
	for _, s := range m.sessionsOf(peer.Principal().UserID) {
		s.touch(now)
	}
}

// keepReasons are the revocation reasons after which the user's
// terminals keep running: ending another login from the session list, the
// expiry of a login and the end of a factor-repair session (which never
// has terminals) and a removed administrator right, which ends no
// session either (a demotion publishes no revocation, the reason
// is listed so that it never ends terminals). Every other reason,
// including any added later, closes every SSH session of the user (fail
// closed). The Python release closed them for sign-out, password change,
// factor reset and lock (user_lifecycle.revoke_user_access).
var keptFor = []principal.Reason{principal.ReasonRevokedByUser, principal.ReasonExpired, principal.ReasonRecoveryEnded, principal.ReasonRoleChanged}

func keepsTerminals(r principal.Reason) bool { return slices.Contains(keptFor, r) }

// generation is the revocation generation of owner, read when an attempt
// starts and checked when its session registers.
func (m *Manager) generation(owner int64) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoked[owner]
}

// Revoked reacts to an ended browser session. The realtime endpoint has
// already cancelled the session's connections, so their streams stop at
// once; unless the reason keeps terminals, every SSH session and pending
// connection attempt of the user ends as well, and an attempt that
// commits concurrently fails to register. Persistent tmux sessions stay
// for a later reattach after a sign-out; for every other reason they end
// and their rows are removed, as the Python release did. Apart from that
// removal, a single write bounded by tmuxEndTimeout, it does not block.
func (m *Manager) Revoked(rev principal.Revocation) {
	if keepsTerminals(rev.Reason) || rev.UserID <= 0 {
		return
	}
	m.mu.Lock()
	m.revoked[rev.UserID]++
	m.mu.Unlock()
	m.cancelAttemptsOf(func(_ attemptKey, a *attempt) bool { return a.owner == rev.UserID })
	end := endRevoke
	if rev.Reason == principal.ReasonLogout {
		end = endDetach
	}
	var live []string
	for _, s := range m.sessionsOf(rev.UserID) {
		live = append(live, s.id)
		s.terminateAs(reasonClosed, nil, end)
	}
	if end == endRevoke {
		// The rows go before Revoked returns: an account deletion removes
		// every row of the account right after it published the
		// revocation, and a detached tmux session it removed first would
		// end without its TMUX_SESSION_NOT_ENDED warning. This is one
		// bounded local write; the kills above stay in the background.
		m.forgetUser(rev.UserID, live)
	}
}

// sweep detaches streams whose oldest frame is overdue and enforces the
// idle timeout and the limit of detached sessions.
func (m *Manager) sweep() {
	t := time.NewTicker(m.cfg.SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			now := m.now()
			for _, a := range m.allAttachments() {
				if m.flow.stale(a.credit, now) {
					m.detach(a, reasonBackpressure)
				}
			}
			m.checkIdle(now)
			m.checkDetached(now)
		}
	}
}

// checkIdle warns once IdleWarning before the timeout and closes sessions
// idle for IdleTimeout. Activity after a warning re-arms it.
func (m *Manager) checkIdle(now time.Time) {
	m.mu.Lock()
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.Unlock()
	for _, s := range list {
		switch s.idleState(now, m.cfg.IdleTimeout, m.cfg.IdleWarning) {
		case idleExpired:
			s.terminate(reasonClosed, nil)
		case idleWarn:
			s.broadcast(protocol.TypeTerminalTimeoutWarn, protocol.TerminalTimeoutWarning{SessionID: s.id})
		}
	}
}

// Shutdown refuses new sessions, cancels pending attempts, ends every
// session and waits for all goroutines of the terminal or for ctx.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.once.Do(func() {
		// Refuse new work first, end what runs while shell closes still
		// start in the background, then stop starting goroutines and wait,
		// bounded by ctx.
		m.mu.Lock()
		m.closing = true
		list := make([]*Session, 0, len(m.sessions))
		for _, s := range m.sessions {
			list = append(list, s)
		}
		m.mu.Unlock()
		m.cancelAttemptsOf(func(attemptKey, *attempt) bool { return true })
		close(m.stop)
		for _, s := range list {
			s.terminate(reasonClosed, nil)
		}
		m.mu.Lock()
		m.stopping = true
		m.mu.Unlock()
	})
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats is a snapshot for diagnostics and tests.
type Stats struct {
	Sessions       int
	Reserved       int // quota slots in use, attempts included
	Attachments    int
	InFlightBytes  int
	InFlightFrames int
}

// Stats returns counters of the capability.
func (m *Manager) Stats() Stats {
	m.mu.Lock()
	n := len(m.sessions)
	m.mu.Unlock()
	b, f := m.flow.inFlight()
	return Stats{Sessions: n, Reserved: m.quota.used(), Attachments: len(m.allAttachments()), InFlightBytes: b, InFlightFrames: f}
}
