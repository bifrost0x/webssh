//go:build lab

package main

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"strconv"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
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

	opened, prompts := labQuickOpen(t, sys, p, protocol.FilesQuickOpen{
		ClientRequestID: "quick_socks",
		OpenTarget: protocol.OpenTarget{Host: "ssh-inner.lab.test", Port: 22, Username: "pwuser",
			AuthType: "password", Password: labPassword(t, l), SOCKSProxyID: route.ID},
	}, inner)
	if prompts == 0 {
		t.Fatal("no host key prompt for the host behind the proxy")
	}
	if opened.Host != "ssh-inner.lab.test" || opened.FileSource.Kind != "sftp" || !opened.FileSource.Security["host_key_verified"] {
		t.Fatalf("opened %+v", opened)
	}
	listHome(ctx, t, sys.fileSources, p, opened.FileSource.SourceID)
}
