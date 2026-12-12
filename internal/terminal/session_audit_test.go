package terminal

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// Opening and closing a terminal leaves one audit line each that names the
// target, the remote user and the route.
func TestSessionOpenAndCloseAreAudited(t *testing.T) {
	m := newManager(t, Config{}, &fakeShells{})
	audit := &recordingAudit{}
	m.audit = audit
	peer := user(t, 1)
	res := open(t, m, peer, 1)
	if werr := call(t, m, peer, protocol.TypeTerminalClose, protocol.SessionRef{SessionID: res.SessionID}, nil); werr != nil {
		t.Fatal(werr)
	}
	eventually(t, "closed audited", func() bool {
		ev, _ := audit.only("SSH_SESSION_CLOSED")
		return len(ev) == 1
	})
	events, kv := audit.only("SSH_SESSION_OPENED", "SSH_SESSION_CLOSED")
	if len(events) != 2 || events[0] != "SSH_SESSION_OPENED" {
		t.Fatalf("audit %v %v", events, kv)
	}
	for i, want := range []string{"routedirect", "reason"} {
		line := fmt.Sprint(kv[i]...)
		for _, part := range []string{"hosth.example", "port22", "ssh_useru", "session_id" + res.SessionID, want} {
			if !strings.Contains(line, part) {
				t.Errorf("%s lacks %q: %s", events[i], part, line)
			}
		}
	}
}

// A shell that ends at once still leaves the opening line first and the
// closing line with the opener; the read loop closes the session while the
// open call may still be returning.
func TestSessionThatEndsAtOnceIsAuditedInOrder(t *testing.T) {
	m := newManager(t, Config{}, &fakeShells{ended: true})
	audit := &recordingAudit{}
	m.audit = audit
	peer := user(t, 1)
	_ = call(t, m, peer, protocol.TypeTerminalOpen, openReq(1, "r1"), nil)
	eventually(t, "closed audited", func() bool {
		ev, _ := audit.only("SSH_SESSION_CLOSED")
		return len(ev) == 1
	})
	events, kv := audit.only("SSH_SESSION_OPENED", "SSH_SESSION_CLOSED")
	if len(events) != 2 || events[0] != "SSH_SESSION_OPENED" {
		t.Fatalf("audit %v %v", events, kv)
	}
	closing := kv[1]
	for i := 0; i+1 < len(closing); i += 2 {
		if closing[i] == "user" && closing[i+1] != "" {
			return
		}
	}
	t.Fatalf("closing line without opener: %v", closing)
}
