package terminal

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// fakeClock is a manager clock the test moves by hand.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

const testDetachedLimit = time.Hour

// detachedConfig limits detached sessions to an hour on clock. The sweeper
// never runs on its own; the tests call checkDetached, and the idle
// timeout is far beyond the times they reach.
func detachedConfig(clock *fakeClock, limit time.Duration) Config {
	return Config{DetachedTimeout: limit, IdleTimeout: 1000 * time.Hour, SweepEvery: time.Hour, clock: clock.Now}
}

func sweepDetached(m *Manager, clock *fakeClock) { m.checkDetached(clock.Now()) }

func live(m *Manager, owner int64, id string) bool {
	_, err := m.lookup(owner, id)
	return err == nil
}

// A detached session whose shell keeps printing ends after the limit;
// output does not count as presence, and the quota slot is free again.
func TestDetachedSessionEndsDespiteOutput(t *testing.T) {
	clock := newFakeClock()
	shells := &fakeShells{}
	m := newLimited(t, 2, 1, detachedConfig(clock, testDetachedLimit), shells)
	audit := &recordingAudit{}
	m.audit = audit
	peer := user(t, 1)
	res := open(t, m, peer, 1)
	sh := shells.last(t)
	m.PeerClosed(peer)

	for range 4 {
		clock.advance(testDetachedLimit / 5)
		sh.push(t, "still building\r\n")
		sweepDetached(m, clock)
		if !live(m, 1, res.SessionID) {
			t.Fatal("ended before the limit")
		}
	}
	clock.advance(testDetachedLimit / 5)
	sh.push(t, "still building\r\n")
	sweepDetached(m, clock)
	if live(m, 1, res.SessionID) {
		t.Fatal("a detached session with output outlived the limit")
	}
	eventually(t, "shell closed", sh.isClosed)
	if st := m.Stats(); st.Sessions != 0 || st.Reserved != 0 {
		t.Fatalf("quota not released: %+v", st)
	}
	open(t, m, user(t, 1), 1)

	events, kv := audit.only("SSH_SESSION_DETACHED_TIMEOUT")
	if len(events) != 1 || events[0] != "SSH_SESSION_DETACHED_TIMEOUT" || !slices.Contains(kv[0], "detached_timeout") ||
		slices.Contains(kv[0], "tmux_session") {
		t.Fatalf("audit %v %v", events, kv)
	}
	if len(peer.Events(protocol.TypeTerminalClosed)) != 0 {
		t.Fatal("a detached session told a closed connection")
	}
}

// The clock runs from the last detach: a reattach resets it, and an
// attached session never ends by this limit.
func TestDetachedClockRestartsOnReattach(t *testing.T) {
	clock := newFakeClock()
	m := newManager(t, detachedConfig(clock, testDetachedLimit), &fakeShells{})
	peer := user(t, 1)
	res := open(t, m, peer, 1)

	clock.advance(2 * testDetachedLimit)
	sweepDetached(m, clock)
	if !live(m, 1, res.SessionID) {
		t.Fatal("an attached session ended")
	}

	if werr := call(t, m, peer, protocol.TypeTerminalDetach, protocol.ChannelRef{Ch: 1}, nil); werr != nil {
		t.Fatal(werr)
	}
	clock.advance(testDetachedLimit - time.Minute)
	other := user(t, 1)
	if werr := call(t, m, other, protocol.TypeTerminalAttach, protocol.TerminalAttach{Ch: 1, SessionID: res.SessionID}, nil); werr != nil {
		t.Fatal(werr)
	}
	m.PeerClosed(other)
	clock.advance(testDetachedLimit - time.Minute)
	sweepDetached(m, clock)
	if !live(m, 1, res.SessionID) {
		t.Fatal("the reattach did not restart the clock")
	}
	clock.advance(time.Minute)
	sweepDetached(m, clock)
	if live(m, 1, res.SessionID) {
		t.Fatal("not ended a limit after the last detach")
	}
}

// A backpressure detach counts as a detach.
func TestDetachedClockStartsAtBackpressureDetach(t *testing.T) {
	clock := newFakeClock()
	m := newManager(t, detachedConfig(clock, testDetachedLimit), &fakeShells{})
	peer := user(t, 1)
	res := open(t, m, peer, 1)
	clock.advance(2 * testDetachedLimit)
	a := m.allAttachments()
	if len(a) != 1 {
		t.Fatalf("attachments %d", len(a))
	}
	m.detach(a[0], reasonBackpressure)
	clock.advance(testDetachedLimit - time.Second)
	sweepDetached(m, clock)
	if !live(m, 1, res.SessionID) {
		t.Fatal("the clock did not start at the backpressure detach")
	}
	clock.advance(time.Second)
	sweepDetached(m, clock)
	if live(m, 1, res.SessionID) {
		t.Fatal("not ended after a backpressure detach")
	}
}

// A session that was never attached counts from its creation.
func TestDetachedClockStartsAtCreationWithoutAttach(t *testing.T) {
	clock := newFakeClock()
	m := newManager(t, detachedConfig(clock, testDetachedLimit), &fakeShells{})
	sh := newFakeShell()
	s := m.newSession(1, sh, protocol.SessionInfo{}, nil)
	if err := m.register(s, 0); err != nil {
		t.Fatal(err)
	}
	s.start(nil)
	clock.advance(testDetachedLimit)
	sweepDetached(m, clock)
	if live(m, 1, s.id) {
		t.Fatal("a never attached session outlived the limit")
	}
	eventually(t, "shell closed", sh.isClosed)
}

// Zero turns the limit off.
func TestDetachedLimitZeroIsOff(t *testing.T) {
	clock := newFakeClock()
	m := newManager(t, detachedConfig(clock, 0), &fakeShells{})
	peer := user(t, 1)
	res := open(t, m, peer, 1)
	m.PeerClosed(peer)
	clock.advance(365 * 24 * time.Hour)
	sweepDetached(m, clock)
	if !live(m, 1, res.SessionID) {
		t.Fatal("ended with the limit off")
	}
}

// With tmux only WebSSH's connection ends: the tmux session is not
// killed, its row stays for a later reattach and the audit entry names it.
func TestDetachedTmuxSessionStaysRestorable(t *testing.T) {
	clock := newFakeClock()
	r := newTmuxRigWith(t, detachedConfig(clock, testDetachedLimit))
	audit := &recordingAudit{}
	r.m.audit = audit
	peer := user(t, 1)
	res := openTmux(t, r, peer, tmuxOpen(1, "r1", ""))
	r.m.PeerClosed(peer)
	clock.advance(testDetachedLimit)
	sweepDetached(r.m, clock)

	h := r.host(t, 0)
	eventually(t, "connection closed", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.closed == 1 })
	if h.ranAny("kill-session") {
		t.Fatalf("tmux killed: %q", h.ran())
	}
	rows := r.rows(t, 1)
	if len(rows) != 1 || rows[0].Connected || rows[0].TmuxSessionName != res.Info.TmuxSessionName {
		t.Fatalf("rows %+v", rows)
	}
	if list, _ := r.m.Persistent(t.Context(), principalOf(1)); len(list) != 1 {
		t.Fatalf("not offered for reattach: %+v", list)
	}
	if st := r.m.Stats(); st.Reserved != 0 {
		t.Fatalf("quota not released: %+v", st)
	}
	events, kv := audit.only("SSH_SESSION_DETACHED_TIMEOUT")
	if len(events) != 1 || events[0] != "SSH_SESSION_DETACHED_TIMEOUT" || !slices.Contains(kv[0], any(res.Info.TmuxSessionName)) {
		t.Fatalf("audit %v %v", events, kv)
	}
}

func TestDetachedTimeoutFromConfig(t *testing.T) {
	if got := FromConfig(config.Terminal{DetachedTimeout: 2 * time.Hour}).DetachedTimeout; got != 2*time.Hour {
		t.Fatalf("FromConfig %v", got)
	}
	c := Config{}
	c.defaults()
	if c.DetachedTimeout != 0 {
		t.Fatalf("zero is not kept as off: %v", c.DetachedTimeout)
	}
}
