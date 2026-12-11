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
