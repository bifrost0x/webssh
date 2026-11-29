//go:build lab

package main

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
)

// labQuickOpen runs files.quick.open on sys for p and answers every host
// key prompt like the terminal's: accepted when the lab published the
// fingerprint for one of svcs. It returns the result and the number of
// host key prompts.
func labQuickOpen(t *testing.T, sys *system, p principal.Principal, req protocol.FilesQuickOpen, svcs ...labService) (protocol.FilesQuickOpened, int) {
	t.Helper()
	ctx := principal.With(t.Context(), p)
	routes := map[string]protocol.Route{}
	for _, r := range append(sys.terminal.Routes(), newSFTPArea(sys).Routes()...) {
		routes[r.Type] = r
	}
	peer := protocoltest.NewPeer(t, p)
	type outcome struct {
		raw  []byte
		werr *protocol.Error
	}
	done := make(chan outcome, 1)
	go func() {
		raw, werr := protocoltest.Call(ctx, routes[protocol.TypeFilesQuickOpen], peer, req)
		done <- outcome{raw, werr}
	}()
	var known []string
	for _, svc := range svcs {
		known = append(known, slices.Collect(maps.Values(svc.Fingerprints))...)
	}
	answered := map[string]bool{}
	var res outcome
	for waiting := true; waiting; {
		select {
		case res = <-done:
			waiting = false
		case <-time.After(20 * time.Millisecond):
		}
		for _, ev := range peer.Events(protocol.TypePromptHostKey) {
			var q protocol.PromptHostKey
			if err := json.Unmarshal(ev.Payload, &q); err != nil {
				t.Fatal(err)
			}
			if answered[q.PromptID] {
				continue
			}
			answered[q.PromptID] = true
			if _, werr := protocoltest.Call(ctx, routes[protocol.TypePromptAnswer], peer,
				protocol.PromptAnswer{PromptID: q.PromptID, Kind: "host_key", Accepted: slices.Contains(known, q.Fingerprint)}); werr != nil {
				t.Fatalf("answer: %+v", werr)
			}
		}
	}
	if res.werr != nil {
		t.Fatalf("quick open: %+v", res.werr)
	}
	var opened protocol.FilesQuickOpened
	if err := json.Unmarshal(res.raw, &opened); err != nil {
		t.Fatal(err)
	}
	return opened, len(answered)
}

// Quick SFTP to a host that only the jump host of the lab reaches
// (ssh-inner behind ssh-bastion), named as the file manager names a saved
// host with a jump host: the typed target and the saved jump host. Both
// hops ask about their host key like the terminal, and the source lists
// the home directory. Nothing is written.
func TestLabQuickSFTPThroughJumpHost(t *testing.T) {
	l := readLab(t)
	inner, bastion := l.Services["ssh-inner"], l.Services["ssh-bastion"]
	sys, _ := openTestSystem(t, nil)
	p := principaltest.User(1)
	ctx := principal.With(t.Context(), p)
	saved, err := sys.hosts.SaveJumpHost(ctx, p.UserID, protocol.HostsJumpSave{
		Name: jsontext.Value(`"lab bastion"`), Host: jsontext.Value(strconv.Quote(bastion.Host)),
		Port: jsontext.Value(strconv.Itoa(bastion.Port)), Username: jsontext.Value(`"pwuser"`),
		AuthType: jsontext.Value(`"password"`)})
	if err != nil {
		t.Fatal(err)
	}
	var jump struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(saved, &jump); err != nil || jump.ID == "" {
		t.Fatalf("jump host %s: %v", saved, err)
	}
	pw := labPassword(t, l)
	opened, prompts := labQuickOpen(t, sys, p, protocol.FilesQuickOpen{
		ClientRequestID: "quick_jump",
		OpenTarget: protocol.OpenTarget{Host: "ssh-inner.lab.test", Port: 22, Username: "pwuser",
			AuthType: "password", Password: pw, JumpHostID: jump.ID, JumpPassword: pw},
	}, bastion, inner)
	if prompts != 2 {
		t.Fatalf("%d host key prompts, want one for the jump host and one for the host", prompts)
	}
	if opened.Host != "ssh-inner.lab.test" || opened.FileSource.Kind != "sftp" || !opened.FileSource.Security["host_key_verified"] {
		t.Fatalf("opened %+v", opened)
	}
	listHome(ctx, t, sys.fileSources, p, opened.FileSource.SourceID)
}
