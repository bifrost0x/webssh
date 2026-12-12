package client

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"golang.org/x/crypto/ssh"
)

type auditLine struct {
	event   string
	warning bool
	kv      map[string]string
}

type recordingAuditor struct {
	mu    sync.Mutex
	lines []auditLine
}

func (a *recordingAuditor) add(event string, warning bool, kv []any) {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[fmt.Sprint(kv[i])] = fmt.Sprint(kv[i+1])
	}
	a.mu.Lock()
	a.lines = append(a.lines, auditLine{event, warning, m})
	a.mu.Unlock()
}
func (a *recordingAuditor) Security(event string, kv ...any)        { a.add(event, false, kv) }
func (a *recordingAuditor) SecurityWarning(event string, kv ...any) { a.add(event, true, kv) }

func (a *recordingAuditor) take() []auditLine {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.lines
	a.lines = nil
	return out
}

func TestHostKeyAuditEvents(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	tgt := target(s, "u", Auth{Password: "pw"})
	presented := ssh.FingerprintSHA256(s.hostKey)
	rec := &recordingAuditor{}

	hk := trusting()
	d, _ := newDialer(hk, nil)
	d.Audit = rec
	c, err := d.Dial(t.Context(), tgt, &prompts{accept: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	got := rec.take()
	if len(got) != 1 || got[0].event != "SSH_HOST_KEY_TRUSTED" || got[0].warning ||
		got[0].kv["fingerprint"] != presented || got[0].kv["host"] != s.host || got[0].kv["hop"] != "target" {
		t.Fatalf("trusted: %+v", got)
	}
	// A known key writes nothing.
	c, err = d.Dial(t.Context(), tgt, &prompts{accept: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if got := rec.take(); len(got) != 0 {
		t.Fatalf("known key: %+v", got)
	}

	pinned := []map[string]any{{"key_type": ssh.KeyAlgoED25519, "fingerprint": "SHA256:pinned", "scope": "user"}}
	changed := fault.New(fault.HostKeyChanged, "")
	changed.Details = map[string]any{"pinned": pinned}
	hk.knownErr = changed
	_, err = d.Dial(t.Context(), tgt, &prompts{accept: true})
	details := fault.DetailsOf(err)
	if fault.CodeOf(err) != fault.HostKeyChanged || details["fingerprint"] != presented || !slices.EqualFunc(details["pinned"].([]map[string]any), pinned, func(a, b map[string]any) bool { return a["fingerprint"] == b["fingerprint"] }) {
		t.Fatalf("changed: %v %v", err, details)
	}
	got = rec.take()
	if len(got) != 1 || got[0].event != "SSH_HOST_KEY_MISMATCH" || !got[0].warning ||
		got[0].kv["fingerprint"] != presented || got[0].kv["pinned"] != ssh.KeyAlgoED25519+" SHA256:pinned" {
		t.Fatalf("mismatch: %+v", got)
	}

	hk.knownErr = fault.New(fault.HostKeyRevoked, "")
	_, err = d.Dial(t.Context(), tgt, &prompts{accept: true})
	if fault.CodeOf(err) != fault.HostKeyRevoked || fault.DetailsOf(err)["fingerprint"] != presented {
		t.Fatalf("revoked: %v %v", err, fault.DetailsOf(err))
	}
	got = rec.take()
	if len(got) != 1 || got[0].event != "SSH_HOST_KEY_REVOKED_PRESENTED" || !got[0].warning || got[0].kv["fingerprint"] != presented {
		t.Fatalf("revoked audit: %+v", got)
	}

	// Another session recorded a different key between check and record.
	hk.knownErr = nil
	race := trusting()
	race.recordErr = fault.New(fault.HostKeyChanged, "")
	d, _ = newDialer(race, nil)
	d.Audit = rec
	if _, err := d.Dial(t.Context(), tgt, &prompts{accept: true}); fault.CodeOf(err) != fault.HostKeyChanged {
		t.Fatalf("record race: %v", err)
	}
	if got := rec.take(); len(got) != 1 || got[0].event != "SSH_HOST_KEY_MISMATCH" || strings.Contains(fmt.Sprint(got[0].kv), "SSH_HOST_KEY_TRUSTED") {
		t.Fatalf("record race audit: %+v", got)
	}
	if calls != 2 {
		t.Fatalf("%d password attempts, want 2", calls)
	}
}
