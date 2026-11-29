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

// Quick SFTP to a host that only the SOCKS5 proxy of the lab reaches
// (ssh-inner behind socks-open), named as the file manager names it: the
// typed target and the saved proxy of the host. The host key prompt is
// answered like the terminal's, and the source lists the home directory.
func TestLabQuickSFTPThroughSOCKS5(t *testing.T) {
	l := readLab(t)
	inner, proxy := l.Services["ssh-inner"], l.Services["socks-open"]
	sys, _ := openTestSystem(t, nil)
	p := principaltest.User(1)
	ctx := principal.With(t.Context(), p)
	saved, err := sys.hosts.SaveSOCKSProxy(ctx, p.UserID, protocol.HostsSOCKSSave{
		Name: jsontext.Value(`"lab socks"`), Host: jsontext.Value(strconv.Quote(proxy.Host)),
		Port: jsontext.Value(strconv.Itoa(proxy.Port)), AuthType: jsontext.Value(`"none"`), RemoteDNS: jsontext.Value(`true`)})
	if err != nil {
		t.Fatal(err)
	}
	var route struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(saved, &route); err != nil || route.ID == "" {
		t.Fatalf("SOCKS5 proxy %s: %v", saved, err)
	}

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
		raw, werr := protocoltest.Call(ctx, routes[protocol.TypeFilesQuickOpen], peer, protocol.FilesQuickOpen{
			ClientRequestID: "quick_socks",
			OpenTarget: protocol.OpenTarget{Host: "ssh-inner.lab.test", Port: 22, Username: "pwuser",
				AuthType: "password", Password: labPassword(t, l), SOCKSProxyID: route.ID},
		})
		done <- outcome{raw, werr}
	}()
	known := slices.Collect(maps.Values(inner.Fingerprints))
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
		t.Fatalf("quick open through SOCKS5: %+v", res.werr)
	}
	if len(answered) == 0 {
		t.Fatal("no host key prompt for the host behind the proxy")
	}
	var opened protocol.FilesQuickOpened
	if err := json.Unmarshal(res.raw, &opened); err != nil {
		t.Fatal(err)
	}
	if opened.Host != "ssh-inner.lab.test" || opened.FileSource.Kind != "sftp" || !opened.FileSource.Security["host_key_verified"] {
		t.Fatalf("opened %+v", opened)
	}
	listHome(ctx, t, sys.fileSources, p, opened.FileSource.SourceID)
}
