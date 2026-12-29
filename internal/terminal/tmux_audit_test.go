package terminal

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

type recordingAudit struct {
	mu     sync.Mutex
	events []string
	kv     [][]any
}

func (a *recordingAudit) Security(event string, kv ...any) { a.SecurityWarning(event, kv...) }

func (a *recordingAudit) SecurityWarning(event string, kv ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
	a.kv = append(a.kv, kv)
}

// only returns the recorded events named in names, in order.
func (a *recordingAudit) only(names ...string) ([]string, [][]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var events []string
	var kv [][]any
	for i, ev := range a.events {
		if slices.Contains(names, ev) {
			events, kv = append(events, ev), append(kv, a.kv[i])
		}
	}
	return events, kv
}

func (a *recordingAudit) snapshot() ([]string, [][]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.events), slices.Clone(a.kv)
}

// A tmux session whose end is asked for but cannot be confirmed (here a
// detached one on a password change) reaches the security audit log.
func TestTmuxNotEndedIsAudited(t *testing.T) {
	r := newTmuxRig(t)
	audit := &recordingAudit{}
	r.m.audit = audit
	r.seed(t, detachedRow("detached", "webssh_detached"))
	r.m.Revoked(principal.Revocation{SessionID: "b", UserID: 1, Reason: principal.ReasonPasswordChanged})
	eventually(t, "audit event", func() bool { e, _ := audit.snapshot(); return len(e) > 0 })
	events, kv := audit.snapshot()
	if events[0] != "TMUX_SESSION_NOT_ENDED" || !slices.Contains(kv[0], "detached") || !slices.Contains(kv[0], "webssh_detached") {
		t.Fatalf("audit %v %v", events, kv)
	}
}

// An account deletion removes every row of the account right after it
// published the lock. The warning for a detached tmux session must
// be written before Revoked returns, or the sweep would remove the row
// first and the warning would be lost.
func TestTmuxNotEndedIsAuditedBeforeAnAccountSweep(t *testing.T) {
	r := newTmuxRig(t)
	audit := &recordingAudit{}
	r.m.audit = audit
	r.seed(t, detachedRow("detached", "webssh_detached"))
	r.m.Revoked(principal.Revocation{UserID: 1, Reason: principal.ReasonAccountLocked})
	// What accounts.TableSweep does in the deletion's second step.
	err := r.m.store.db.Write(t.Context(), func(tx *storeTx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM terminal_persistent_sessions WHERE user_id = 1`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	events, kv := audit.snapshot()
	if len(events) != 1 || events[0] != "TMUX_SESSION_NOT_ENDED" || !slices.Contains(kv[0], "webssh_detached") {
		t.Fatalf("audit before the sweep: %v %v", events, kv)
	}
}

// Every banner decision reaches the security audit with the user, the
// target, the outcome and the client address, as SSH_AUTH_BANNER_DECISION
// did in 3.3.
func TestBannerDecisionAudited(t *testing.T) {
	shells := &fakeShells{before: func(ctx context.Context, ix client.Interaction) error {
		for _, role := range []client.Role{client.RoleJump, client.RoleTarget, client.RoleTarget} {
			if _, err := ix.Banner(ctx, client.BannerPrompt{Role: role, Host: "h", Port: 2222, Banner: "legal"}); err != nil {
				return err
			}
		}
		return fault.New(fault.BannerDeclined, "")
	}}
	m := newManager(t, Config{PromptTimeout: 300 * time.Millisecond}, shells)
	audit := &recordingAudit{}
	m.audit = audit
	peer := user(t, 1)
	done := make(chan *protocol.Error, 1)
	go func() { done <- call(t, m, peer, protocol.TypeTerminalOpen, openReq(1, "req-b"), nil) }()
	for i, accept := range []bool{true, false} {
		var ev []protocolEvent
		eventually(t, "banner prompt", func() bool { ev = peer.Events(protocol.TypePromptBanner); return len(ev) > i })
		b := decode[protocol.PromptBanner](t, ev[i])
		if werr := call(t, m, peer, protocol.TypePromptAnswer, protocol.PromptAnswer{PromptID: b.PromptID, Kind: "banner", Accepted: accept}, nil); werr != nil {
			t.Fatal(werr)
		}
	}
	<-done
	events, kv := audit.only("SSH_AUTH_BANNER_DECISION")
	want := []string{"ACCEPTED", "DECLINED", "TIMED_OUT"}
	if len(events) != len(want) {
		t.Fatalf("audit %v %v", events, kv)
	}
	for i, ev := range events {
		line := fmt.Sprint(kv[i]...)
		if ev != "SSH_AUTH_BANNER_DECISION" || !strings.Contains(line, "result"+want[i]) || !strings.Contains(line, "port2222") ||
			!strings.Contains(line, "ip_address") {
			t.Fatalf("audit %d: %s %q", i, ev, line)
		}
	}
	if line := fmt.Sprint(kv[0]...); !strings.Contains(line, "contextjump_host") {
		t.Fatalf("jump host context missing: %q", line)
	}
}

// The user ends tmux and the host does not confirm it.
func TestUnconfirmedEndOfTmuxIsAudited(t *testing.T) {
	r := newTmuxRig(t)
	audit := &recordingAudit{}
	r.m.audit = audit
	r.next = func() *fakeHost { return &fakeHost{kill: 1, killStderr: "lost server"} }
	peer := user(t, 1)
	res := openTmux(t, r, peer, tmuxOpen(1, "r1", ""))
	if werr := call(t, r.m, peer, protocol.TypeTerminalClose, protocol.SessionRef{SessionID: res.SessionID}, nil); werr != nil {
		t.Fatal(werr)
	}
	h := r.host(t, 0)
	eventually(t, "connection closed", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.closed == 1 })
	events, kv := audit.only("TMUX_SESSION_NOT_ENDED")
	if len(events) != 1 || !slices.Contains(kv[0], "kill_unconfirmed") || !slices.Contains(kv[0], any(res.Info.TmuxSessionName)) ||
		!slices.Contains(kv[0], any("h.example")) {
		t.Fatalf("audit %v %v", events, kv)
	}
}
