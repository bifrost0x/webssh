//go:build lab

package terminal

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// TestLabBannerDecisionAudited opens a terminal against an OpenSSH server
// with a pre-authentication banner (testdata of internal/ssh/client,
// banner-lab.sh starts one): accepting and declining the banner each
// reach the security audit as SSH_AUTH_BANNER_DECISION.
func TestLabBannerDecisionAudited(t *testing.T) {
	addr, password := os.Getenv("WEBSSH_BANNER_ADDR"), os.Getenv("WEBSSH_BANNER_PASSWORD")
	if addr == "" {
		t.Fatal("run with a banner server (WEBSSH_BANNER_ADDR, WEBSSH_BANNER_PASSWORD)")
	}
	host, portText, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(portText)
	tg := client.Target{Owner: 1, Hop: client.Hop{Host: host, Port: port, User: "pwuser", Auth: client.Auth{Password: password}}}
	m, _ := newLabTmuxManager(t, fakeProfiles{"banner": tg})
	audit := &recordingAudit{}
	m.audit = audit
	for i, accept := range []bool{true, false} {
		peer := user(t, 1)
		done := make(chan *protocol.Error, 1)
		go func() {
			done <- call(t, m, peer, protocol.TypeTerminalOpen, protocol.TerminalOpen{Ch: uint32(i + 1), RequestID: fmt.Sprint("b", i), Rows: 24, Cols: 80,
				Target: protocol.OpenTarget{ProfileID: "banner", AuthType: "password"}}, nil)
		}()
		answered := map[string]bool{}
		var werr *protocol.Error
	wait:
		for {
			select {
			case werr = <-done:
				break wait
			case <-time.After(20 * time.Millisecond):
			}
			for _, ev := range peer.Events(protocol.TypePromptHostKey) {
				if q := decode[protocol.PromptHostKey](t, ev); !answered[q.PromptID] {
					answered[q.PromptID] = true
					_ = call(t, m, peer, protocol.TypePromptAnswer, protocol.PromptAnswer{PromptID: q.PromptID, Kind: "host_key", Accepted: true}, nil)
				}
			}
			for _, ev := range peer.Events(protocol.TypePromptBanner) {
				if q := decode[protocol.PromptBanner](t, ev); !answered[q.PromptID] {
					answered[q.PromptID] = true
					_ = call(t, m, peer, protocol.TypePromptAnswer, protocol.PromptAnswer{PromptID: q.PromptID, Kind: "banner", Accepted: accept}, nil)
				}
			}
		}
		if accept != (werr == nil) {
			t.Fatalf("open with banner accepted=%v: %+v", accept, werr)
		}
	}
	events, kv := audit.snapshot()
	var results []string
	for i, ev := range events {
		if ev != "SSH_AUTH_BANNER_DECISION" {
			continue
		}
		line := fmt.Sprint(kv[i]...)
		if !strings.Contains(line, "host"+host) || !strings.Contains(line, "port"+portText) || !strings.Contains(line, "contexttarget") {
			t.Fatalf("audit %q", line)
		}
		results = append(results, line[strings.Index(line, "result"):])
	}
	if len(results) != 2 || !strings.HasPrefix(results[0], "resultACCEPTED") || !strings.HasPrefix(results[1], "resultDECLINED") {
		t.Fatalf("banner decisions %q (events %v)", results, events)
	}
}
