package main

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
	"github.com/bifrost0x/webssh/internal/sharing"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/vault"
)

const sharePassword = "sharing-admin-password-1"

// shareRig is the whole server with an owner, who saved the in-process SSH
// host with its password, and a recipient with an open page.
type shareRig struct {
	sys       *system
	base      string
	host      *sshHost
	hostID    string
	owner     *http.Client
	recipient *http.Client
	user      principal.Principal
	peer      *protocoltest.Peer
	open      protocol.Route
}

func newShareRig(t *testing.T) *shareRig {
	t.Helper()
	sys, ts := openTestSystem(t, map[string]string{"ADMIN_PANEL_ENABLED": "true"})
	r := &shareRig{sys: sys, base: ts.URL, host: startSSHHost(t), owner: signUp(t, ts.URL, "olivia", sharePassword)}
	rene, err := sys.accounts.Create(t.Context(), accounts.CreateRequest{Username: "rene", Password: "rene-password-1", ByAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	r.recipient = signIn(t, ts.URL, "rene", "rene-password-1")
	r.user = principal.Principal{UserID: rene.ID, Username: "rene", SessionID: "s-rene", Secure: true}
	r.peer = protocoltest.NewPeer(t, r.user)
	for _, route := range sys.terminal.Routes() {
		if route.Type == protocol.TypeTerminalOpen {
			r.open = route
		}
	}
	enableCredentials(t, sys)
	r.saveHost(t, "root", "box-secret")
	return r
}

func (r *shareRig) saveHost(t *testing.T, user, password string) {
	t.Helper()
	ctx := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1"})
	quote := func(s string) jsontext.Value { return jsontext.Value(strconv.Quote(s)) }
	req := protocol.HostsProfileSave{Name: quote("Box"), Host: quote("127.0.0.1"), Port: jsontext.Value(strconv.Itoa(r.host.addr.Port)),
		Username: quote(user), AuthType: quote("password")}
	if r.hostID != "" {
		req.ID = quote(r.hostID)
	}
	saved, err := r.sys.hosts.SaveProfile(ctx, 1, req)
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(saved, &rec)
	r.hostID = rec.ID
	if password == "" {
		return
	}
	payload := map[string]any{"resource_id": rec.ID, "name": "Box", "password": password, "confirm_target": true}
	mutation := map[string]any{"method": vault.MethodCreate}
	maps.Copy(mutation, payload)
	body, _ := json.Marshal(map[string]any{"operation": "native", "mutation": mutation})
	out, err := r.sys.vault.Prepare(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Intent string `json:"intent"`
	}
	_ = json.Unmarshal(out, &in)
	payload["intent"] = in.Intent
	body, _ = json.Marshal(payload)
	if _, err := r.sys.vault.Apply(ctx, vault.MethodCreate, "", body, ""); err != nil {
		t.Fatal(err)
	}
}

func (r *shareRig) allow(t *testing.T, on bool) {
	t.Helper()
	grant := adminGrant(t, r.owner, r.base, "settings.update", "global", sharePassword)
	if status, body := apiCall(t, r.owner, r.base, http.MethodPost, "/admin/api/settings", map[string]bool{"host_sharing_enabled": on}, grant); status != http.StatusOK {
		t.Fatalf("settings: %d %s", status, body)
	}
}

func (r *shareRig) try(t *testing.T) (int, string) {
	t.Helper()
	target := sharing.GiveTarget(r.hostID, "rene")
	var out struct {
		Intent string `json:"intent"`
		Grant  string `json:"grant"`
	}
	status, body := apiCall(t, r.owner, r.base, http.MethodPost, "/api/account/step-up/intents",
		map[string]string{"action": string(principal.ActionHostShare), "target": target}, "")
	if status != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("step-up intent: %d %s", status, body)
	}
	status, body = apiCall(t, r.owner, r.base, http.MethodPost, "/api/account/step-up/password",
		map[string]string{"intent": out.Intent, "password": sharePassword}, "")
	if status != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("step-up: %d %s", status, body)
	}
	return apiCall(t, r.owner, r.base, http.MethodPost, "/api/host-shares", map[string]any{"host_id": r.hostID, "username": "rene", "days": 1}, out.Grant)
}

func (r *shareRig) share(t *testing.T) string {
	t.Helper()
	status, body := r.try(t)
	var out struct {
		Share sharing.Share `json:"share"`
	}
	if err := json.Unmarshal([]byte(body), &out); status != http.StatusOK || err != nil {
		t.Fatalf("share: %d %s %v", status, body, err)
	}
	return out.Share.ID
}

func (r *shareRig) connect(t *testing.T, shareID string) (protocol.TerminalOpened, *protocol.Error) {
	t.Helper()
	raw, perr := protocoltest.Call(principal.With(t.Context(), r.peer.Principal()), r.open, r.peer, protocol.TerminalOpen{Ch: 1, RequestID: "open", Rows: 24, Cols: 80,
		Target: protocol.OpenTarget{ProfileID: "share:" + shareID, AuthType: protocol.AuthPassword, Password: "typed", UseTmux: true,
			Startup: &protocol.Startup{Mode: "free_text", Commands: "id"}}})
	var out protocol.TerminalOpened
	if perr == nil {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
	}
	return out, perr
}

func (r *shareRig) waitClosed(t *testing.T, events int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conns, _, _ := r.host.state()
		if conns == 0 && len(r.peer.Events(protocol.TypeTerminalClosed)) == events {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections, %d closed events, want 0 and %d", conns, len(r.peer.Events(protocol.TypeTerminalClosed)), events)
		}
	}
}

// End to end: an owner shares a host with a saved password; the
// recipient opens it without ever seeing the password or the owner's
// records, runs only the login shell on it, and loses the session as soon
// as the share, the switch or the owner's target is gone.
func TestSharedHostThroughTheServer(t *testing.T) {
	r := newShareRig(t)
	if status, body := r.try(t); status != http.StatusNotFound && status != http.StatusConflict && !strings.Contains(body, "host_share_disabled") {
		t.Fatalf("sharing is on by default: %d %s", status, body)
	}
	r.allow(t, true)
	if status, body := r.try(t); status != http.StatusConflict || !strings.Contains(body, "host_share_unverified") {
		t.Fatalf("a host whose key the owner never accepted: %d %s", status, body)
	}
	if err := r.sys.hostkeys.Record(t.Context(), 1, "127.0.0.1", r.host.addr.Port, r.host.key); err != nil {
		t.Fatal(err)
	}
	id := r.share(t)

	opened, perr := r.connect(t, id)
	if perr != nil {
		t.Fatalf("open: %+v", perr)
	}
	if r.host.password != "box-secret" {
		t.Errorf("signed in with %q", r.host.password)
	}
	info := opened.Info
	if info.ProfileID != "share:"+id || info.KeyID != "" || info.Username != "root" || info.UseTmux {
		t.Errorf("session info %+v", info)
	}
	if _, commands, _ := r.host.state(); len(commands) != 0 {
		t.Errorf("commands ran on the shared host: %q", commands)
	}
	if _, body := get(t, r.recipient, r.base+"/api/host-shares"); !strings.Contains(body, id) || strings.Contains(body, r.hostID) || strings.Contains(body, "box-secret") {
		t.Errorf("the recipient reads %s", body)
	}
	// Quick SFTP and everything else that takes a profile id knows no share.
	if _, err := r.sys.terminal.Target(principal.With(t.Context(), r.user), r.user.UserID, protocol.OpenTarget{ProfileID: "share:" + id}); !fault.Is(err, fault.NotFound) {
		t.Errorf("a share as a saved host: %v", err)
	}

	if status, body := apiCall(t, r.owner, r.base, http.MethodDelete, "/api/host-shares/"+id, nil, ""); status != http.StatusOK {
		t.Fatalf("end: %d %s", status, body)
	}
	r.waitClosed(t, 1)
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.NotFound {
		t.Fatalf("an ended share: %+v", perr)
	}

	id = r.share(t)
	if _, perr := r.connect(t, id); perr != nil {
		t.Fatalf("shared again: %+v", perr)
	}
	r.allow(t, false)
	r.waitClosed(t, 2)
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.NotAvailable {
		t.Fatalf("switched off: %+v", perr)
	}

	r.allow(t, true)
	if _, perr := r.connect(t, id); perr != nil {
		t.Fatalf("switched on again: %+v", perr)
	}
	r.saveHost(t, "admin", "")
	recheckShares(t.Context(), r.sys) // the periodic check
	r.waitClosed(t, 3)
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.Conflict {
		t.Fatalf("changed host: %+v", perr)
	}
	r.saveHost(t, "root", "")

	// Over plain HTTP no saved password is used, as for the owner.
	plain := r.user
	plain.Secure = false
	r.peer = protocoltest.NewPeer(t, plain)
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.HTTPSRequired {
		t.Fatalf("without HTTPS: %+v", perr)
	}
	r.peer = protocoltest.NewPeer(t, r.user)

	// A changed host key is the owner's to check: the recipient reads
	// neither the trusted key nor a way to change it.
	r.host.changeKey(t)
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.HostKeyChanged || perr.Details["reason"] != "host_share_key_changed" || len(perr.Details) != 1 {
		t.Fatalf("changed host key: %+v", perr)
	}
	// A key the owner removed cannot be accepted by the recipient.
	keys, err := r.sys.hostkeys.List(t.Context(), 1)
	if err != nil || len(keys) != 1 {
		t.Fatalf("host keys %v %v", keys, err)
	}
	if err := r.sys.hostkeys.Delete(t.Context(), 1, keys[0].ID, "", false); err != nil {
		t.Fatal(err)
	}
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.HostKeyNotAccepted || !strings.Contains(perr.Message, "owner") {
		t.Fatalf("unknown host key: %+v", perr)
	}
	if got := r.peer.Events(protocol.TypePromptHostKey); len(got) != 0 {
		t.Errorf("the recipient was asked about the host key")
	}
	log, err := os.ReadFile(filepath.Join(r.sys.cfg.DataDir, "logs", "security_audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	for l := range strings.Lines(string(log)) {
		if strings.Contains(l, "SSH_CONNECT_FAILED") {
			failed++
			if !strings.Contains(l, "shared_by=olivia") || !strings.Contains(l, "share_id="+id) {
				t.Errorf("a failed connection does not name the share: %s", l)
			}
		}
	}
	if failed != 2 {
		t.Errorf("%d failed connections in the audit log, want 2", failed)
	}
}

// A share that reaches its end date closes the session, and connecting
// again is refused with that reason, not as a share somebody ended.
func TestExpiredShareSaysSo(t *testing.T) {
	r := newShareRig(t)
	r.allow(t, true)
	if err := r.sys.hostkeys.Record(t.Context(), 1, "127.0.0.1", r.host.addr.Port, r.host.key); err != nil {
		t.Fatal(err)
	}
	id := r.share(t)
	if _, perr := r.connect(t, id); perr != nil {
		t.Fatalf("open: %+v", perr)
	}
	err := r.sys.settings.ChangeHostShares(t.Context(), 1, func(raw jsontext.Value) (jsontext.Value, error) {
		var shares []map[string]any
		if err := json.Unmarshal(raw, &shares); err != nil {
			return nil, err
		}
		shares[0]["expires_at"] = time.Now().Unix() - 1
		return json.Marshal(shares)
	})
	if err != nil {
		t.Fatal(err)
	}
	recheckShares(t.Context(), r.sys)
	r.waitClosed(t, 1)
	var closed protocol.TerminalClosed
	if err := json.Unmarshal(r.peer.Events(protocol.TypeTerminalClosed)[0].Payload, &closed); err != nil || closed.Reason != "The share of this host has expired" {
		t.Errorf("close reason %+v %v", closed, err)
	}
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.NotFound || perr.Details["reason"] != "host_share_expired" {
		t.Errorf("connecting again: %+v", perr)
	}
}

func TestTargetDigestFollowsTheRouteOnly(t *testing.T) {
	base := func() client.Target {
		return client.Target{Hop: client.Hop{Host: "h", Port: 22, User: "u"}, Jumps: []client.Hop{{Host: "j", Port: 22, User: "v"}},
			Proxy: &client.SOCKS{Host: "p", Port: 1080, Username: "w"}}
	}
	want := targetDigest(base())
	for name, change := range map[string]func(*client.Target){
		"host": func(t *client.Target) { t.Hop.Host = "x" }, "port": func(t *client.Target) { t.Hop.Port = 23 },
		"user": func(t *client.Target) { t.Hop.User = "x" }, "jump host": func(t *client.Target) { t.Jumps[0].Host = "x" },
		"no jump host": func(t *client.Target) { t.Jumps = nil }, "proxy": func(t *client.Target) { t.Proxy.Host = "x" },
		"no proxy": func(t *client.Target) { t.Proxy = nil }, "name resolution": func(t *client.Target) { t.Proxy.RemoteDNS = true },
		"moved quote": func(t *client.Target) { t.Hop.Host, t.Hop.User = `h" 22 "u`, "" },
	} {
		target := base()
		change(&target)
		if targetDigest(target) == want {
			t.Errorf("%s does not change the target", name)
		}
	}
	same := base()
	same.Hop.Auth, same.Hop.Legacy = client.Auth{KeyID: "k", Password: "p"}, true
	if targetDigest(same) != want {
		t.Error("the sign-in changes the target")
	}
}

// reset-password beside the running server ends the shares the account
// gave, because whoever knew the old password may have given them. What
// others share with the account stays.
func TestResetPasswordEndsGivenShares(t *testing.T) {
	r := newShareRig(t)
	r.allow(t, true)
	if err := r.sys.hostkeys.Record(t.Context(), 1, "127.0.0.1", r.host.addr.Port, r.host.key); err != nil {
		t.Fatal(err)
	}
	id := r.share(t)
	if _, perr := r.connect(t, id); perr != nil {
		t.Fatalf("connect: %+v", perr)
	}
	t.Setenv("DATA_DIR", r.sys.cfg.DataDir)
	t.Setenv("SECRET_KEY", "system-test-secret-0123456789abcdef")
	reset := func(username string) string {
		t.Helper()
		code, out, e := runIn(t, "fixture-pw2\nfixture-pw2\n", "webssh", "reset-password", "--username", username)
		if code != 0 {
			t.Fatalf("reset %s: %d %s", username, code, e)
		}
		return out
	}

	if out := reset("rene"); strings.Contains(out, "Host shares") {
		t.Errorf("the recipient gave no share: %q", out)
	}
	recheckShares(t.Context(), r.sys)
	if conns, _, _ := r.host.state(); conns != 1 {
		t.Fatalf("%d connections after the reset of the recipient, want 1", conns)
	}

	if out := reset("olivia"); !strings.Contains(out, "Host shares it gave: 1, all ended.") {
		t.Errorf("output: %q", out)
	}
	recheckShares(t.Context(), r.sys) // the periodic check
	r.waitClosed(t, 1)
	if _, perr := r.connect(t, id); perr == nil || perr.Code != fault.NotFound {
		t.Fatalf("after the reset of the owner: %+v", perr)
	}
	log, err := os.ReadFile(filepath.Join(r.sys.cfg.DataDir, "logs", "security_audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"user=rene", "host_shares_ended=1 | user=olivia"} {
		if !strings.Contains(string(log), "PASSWORD_RESET_CLI | "+want) {
			t.Errorf("audit log lacks %q", want)
		}
	}
}
