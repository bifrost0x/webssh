package terminal

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

const forgetName = "webssh_u_h_example_22_0a0b0c0d"

// markConnected leaves the rows as a killed server process does.
func (r *tmuxRig) markConnected(t *testing.T) {
	t.Helper()
	err := r.m.store.db.Write(t.Context(), func(tx *storeTx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE terminal_persistent_sessions SET connected = 1`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func rowIDs(rows []PersistentRow) []string {
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.SessionID)
	}
	return ids
}

// Closing a reconnect tab removes its offer for good, with every other
// dead row of the same tmux session, and never contacts the host.
func TestForgetRemovesTheReconnectOffer(t *testing.T) {
	for _, connected := range []bool{false, true} {
		r := newTmuxRig(t)
		audit := &recordingAudit{}
		r.m.audit = audit
		r.seed(t, detachedRow("old", forgetName), detachedRow("older", forgetName), detachedRow("other", "webssh_other"))
		if connected {
			r.markConnected(t)
		}
		if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalClose, protocol.SessionRef{SessionID: "old", Forget: true}, nil); werr != nil {
			t.Fatalf("forget: %+v", werr)
		}
		if ids := rowIDs(r.rows(t, 1)); !slices.Equal(ids, []string{"other"}) {
			t.Fatalf("rows %v", ids)
		}
		if list, err := r.m.Persistent(t.Context(), principalOf(1)); err != nil || len(list) != 1 {
			t.Fatalf("offers %+v %v", list, err)
		}
		if len(r.hosts) != 0 {
			t.Fatal("the host was contacted")
		}
		events, kv := audit.only("TMUX_SESSION_NOT_ENDED")
		if len(events) != 1 || !slices.Contains(kv[0], any("forgotten")) || !slices.Contains(kv[0], any(forgetName)) {
			t.Fatalf("audit %v %v", events, kv)
		}
	}
}

// Only the owner's explicit request removes an offer: a plain close may
// come from a reconnect whose old connection had just dropped.
func TestCloseWithoutForgetKeepsTheOffer(t *testing.T) {
	for name, tc := range map[string]struct {
		user int64
		ref  protocol.SessionRef
	}{
		"plain close":   {1, protocol.SessionRef{SessionID: "old"}},
		"other detach":  {2, protocol.SessionRef{SessionID: "old", Detach: true}},
		"ended tmux":    {1, protocol.SessionRef{SessionID: "ended", Detach: true}},
		"another user":  {2, protocol.SessionRef{SessionID: "old", Forget: true}},
		"unknown offer": {1, protocol.SessionRef{SessionID: "unknown", Forget: true}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTmuxRig(t)
			r.seed(t, detachedRow("old", forgetName))
			werr := call(t, r.m, user(t, tc.user), protocol.TypeTerminalClose, tc.ref, nil)
			if werr == nil || werr.Code != fault.NotFound {
				t.Fatalf("answer %+v", werr)
			}
			if rows := r.rows(t, 1); len(rows) != 1 {
				t.Fatalf("rows %+v", rows)
			}
		})
	}
}

// Detach on a dropped session confirms that it is still offered, and wins
// over Forget.
func TestDetachOfADroppedSessionKeepsTheOffer(t *testing.T) {
	r := newTmuxRig(t)
	r.seed(t, detachedRow("old", forgetName))
	ref := protocol.SessionRef{SessionID: "old", Detach: true, Forget: true}
	if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalClose, ref, nil); werr != nil {
		t.Fatalf("detach: %+v", werr)
	}
	if rows := r.rows(t, 1); len(rows) != 1 || len(r.hosts) != 0 {
		t.Fatalf("rows %+v hosts %d", rows, len(r.hosts))
	}
}

// Asking whether a session can be resumed changes nothing, unlike a
// detach: the page may have lost a session the server still holds.
func TestResumableOnlyAnswers(t *testing.T) {
	r := newTmuxRig(t)
	peer := user(t, 1)
	res := openTmux(t, r, peer, tmuxOpen(1, "r1", ""))
	r.seed(t, detachedRow("old", forgetName))
	for name, tc := range map[string]struct {
		user  int64
		id    string
		live  bool
		found bool
	}{
		"live session":  {1, res.SessionID, true, true},
		"offered":       {1, "old", false, true},
		"ended tmux":    {1, "ended", false, false},
		"another user":  {2, "old", false, false},
		"another users": {2, res.SessionID, false, false},
	} {
		var out protocol.TerminalResumable
		werr := call(t, r.m, user(t, tc.user), protocol.TypeTerminalResumable, protocol.SessionRef{SessionID: tc.id}, &out)
		if (werr == nil) != tc.found || out.Live != tc.live || werr != nil && werr.Code != fault.NotFound {
			t.Errorf("%s: %+v %+v", name, out, werr)
		}
	}
	if !live(r.m, 1, res.SessionID) || len(r.rows(t, 1)) != 2 {
		t.Fatalf("rows %+v", r.rows(t, 1))
	}
	// Switched off, tmux cannot be resumed; the row stays for later.
	r.m.tmuxEnabled = func(context.Context) (bool, error) { return false, nil }
	werr := call(t, r.m, peer, protocol.TypeTerminalResumable, protocol.SessionRef{SessionID: "old"}, nil)
	if werr == nil || werr.Code != fault.NotFound || len(r.rows(t, 1)) != 2 {
		t.Fatalf("answer %+v rows %+v", werr, r.rows(t, 1))
	}
	// An unreadable setting is not an ended session.
	r.m.tmuxEnabled = func(context.Context) (bool, error) { return false, errors.New("database is locked") }
	werr = call(t, r.m, peer, protocol.TypeTerminalResumable, protocol.SessionRef{SessionID: "old"}, nil)
	if werr == nil || werr.Code != fault.StorageError {
		t.Fatalf("unreadable setting: %+v", werr)
	}
}

// Right after a terminal ended, the answer waits until the host has said
// whether tmux ended with it, but not for a host that does not answer.
func TestResumableWaitsForTheEndOfTmux(t *testing.T) {
	for _, answers := range []bool{true, false} {
		r := newTmuxRig(t)
		hold := make(chan struct{})
		release := sync.OnceFunc(func() { close(hold) })
		t.Cleanup(release)
		r.next = func() *fakeHost { return &fakeHost{has: 1, holdHas: hold} }
		peer := user(t, 1)
		res := openTmux(t, r, peer, tmuxOpen(1, "r1", ""))
		_ = r.host(t, 0).pty.Close()
		eventually(t, "session ended", func() bool { return !live(r.m, 1, res.SessionID) })
		if answers {
			time.AfterFunc(50*time.Millisecond, release)
		}
		var out protocol.TerminalResumable
		werr := call(t, r.m, peer, protocol.TypeTerminalResumable, protocol.SessionRef{SessionID: res.SessionID}, &out)
		if answers && (werr == nil || werr.Code != fault.NotFound) || !answers && (werr != nil || out.Live) {
			t.Errorf("answers %v: %+v %+v", answers, out, werr)
		}
	}
}

// A leftover row goes, the row of a session attached to the same tmux
// session stays.
func TestForgetKeepsLiveSessions(t *testing.T) {
	r := newTmuxRig(t)
	r.seed(t, detachedRow("old", forgetName))
	peer := user(t, 1)
	res := openTmux(t, r, peer, tmuxOpen(1, "r1", forgetName))
	r.seed(t, detachedRow("leftover", forgetName))
	if werr := call(t, r.m, peer, protocol.TypeTerminalClose, protocol.SessionRef{SessionID: "leftover", Forget: true}, nil); werr != nil {
		t.Fatalf("forget: %+v", werr)
	}
	if ids := rowIDs(r.rows(t, 1)); !slices.Equal(ids, []string{res.SessionID}) || !live(r.m, 1, res.SessionID) {
		t.Fatalf("rows %v", ids)
	}
}

// Two browsers reattach the same tmux session at once: the row of the one
// not registered yet is no leftover for the other, nor an offer.
func TestReattachKeepsTheRowOfAnUnregisteredSession(t *testing.T) {
	r := newTmuxRig(t)
	first := r.m.newSession(1, newFakeShell(), protocol.SessionInfo{Host: "h.example", Port: 22, Username: "u", AuthType: "password"}, func() {})
	first.tmux = &tmuxBinding{name: forgetName, reattach: true, host: &fakeHost{}}
	r.m.recordTmux(first)
	if list, err := r.m.Persistent(t.Context(), principalOf(1)); err != nil || len(list) != 0 {
		t.Fatalf("offers %+v %v", list, err)
	}
	second := openTmux(t, r, user(t, 1), tmuxOpen(1, "r1", forgetName))
	if ids := rowIDs(r.rows(t, 1)); !slices.Equal(ids, []string{first.id, second.SessionID}) {
		t.Fatalf("rows %v", ids)
	}
	r.m.recorded(first.id)
	if len(r.m.recording) != 0 {
		t.Fatalf("still recording %v", r.m.recording)
	}
}

// Forget on a session that is live after all closes it as usual.
func TestForgetOfALiveSessionEndsTmux(t *testing.T) {
	r := newTmuxRig(t)
	peer := user(t, 1)
	res := openTmux(t, r, peer, tmuxOpen(1, "r1", ""))
	if werr := call(t, r.m, peer, protocol.TypeTerminalClose, protocol.SessionRef{SessionID: res.SessionID, Forget: true}, nil); werr != nil {
		t.Fatal(werr)
	}
	h := r.host(t, 0)
	eventually(t, "closed", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.closed == 1 })
	if !h.ranAny("kill-session") || len(r.rows(t, 1)) != 0 {
		t.Fatalf("commands %q rows %+v", h.ran(), r.rows(t, 1))
	}
}

// A killed server leaves its rows marked connected. The reattach replaces
// them, or the old offer would come back beside the new session.
func TestReattachReplacesRowsOfAKilledServer(t *testing.T) {
	r := newTmuxRig(t)
	r.seed(t, detachedRow("old", forgetName), detachedRow("older", forgetName))
	r.markConnected(t)
	res := openTmux(t, r, user(t, 1), tmuxOpen(1, "r1", forgetName))
	if ids := rowIDs(r.rows(t, 1)); !slices.Equal(ids, []string{res.SessionID}) {
		t.Fatalf("rows %v", ids)
	}
}
