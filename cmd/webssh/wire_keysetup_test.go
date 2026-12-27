package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/auth/stepup"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/keysetup"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/vault"
)

const setupPassword = "key-setup-password-1"

// sshAccount is an SSH server with one account: it signs in with a
// password or a key of its authorized_keys and runs commands with sh in
// its home directory.
type sshAccount struct {
	addr *net.TCPAddr
	home string

	mu       sync.Mutex
	noKeys   bool   // key sign-in is off
	noShell  bool   // commands are refused
	keyOnly  bool   // commands are refused after a sign-in with a key
	banner   string // shown before the sign-in
	logins   []string
	onLogin  func(method string)
	accepted map[net.Conn]bool
}

func (a *sshAccount) set(change func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change()
}

func (a *sshAccount) login(method string) {
	a.mu.Lock()
	a.logins = append(a.logins, method)
	hook := a.onLogin
	a.mu.Unlock()
	if hook != nil {
		hook(method)
	}
}

func (a *sshAccount) keysFile() string { return filepath.Join(a.home, ".ssh", "authorized_keys") }

func (a *sshAccount) keys(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(a.keysFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

func startSSHAccount(t *testing.T) *sshAccount {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &sshAccount{addr: l.Addr().(*net.TCPAddr), home: t.TempDir(), accepted: map[net.Conn]bool{}}
	cfg := &ssh.ServerConfig{
		BannerCallback: func(ssh.ConnMetadata) string { a.mu.Lock(); defer a.mu.Unlock(); return a.banner },
		PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if string(password) != "host-secret" {
				return nil, errors.New("wrong password")
			}
			return &ssh.Permissions{Extensions: map[string]string{"method": "password"}}, nil
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			a.mu.Lock()
			off := a.noKeys
			a.mu.Unlock()
			rest, _ := os.ReadFile(a.keysFile())
			for !off && len(rest) > 0 {
				var known ssh.PublicKey
				var err error
				if known, _, _, rest, err = ssh.ParseAuthorizedKey(rest); err != nil {
					break
				}
				if bytes.Equal(known.Marshal(), key.Marshal()) {
					return &ssh.Permissions{Extensions: map[string]string{"method": "key"}}, nil
				}
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(signer)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = l.Close()
		a.set(func() {
			for c := range a.accepted {
				_ = c.Close()
			}
		})
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			a.set(func() { a.accepted[conn] = true })
			wg.Go(func() { a.serve(conn, cfg) })
		}
	})
	return a
}

func (a *sshAccount) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = conn.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	method := sc.Permissions.Extensions["method"]
	a.login(method)
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range reqs {
				a.mu.Lock()
				refused := a.noShell || a.keyOnly && method == "key"
				a.mu.Unlock()
				var cmd struct{ Command string }
				if req.Type != "exec" || refused || ssh.Unmarshal(req.Payload, &cmd) != nil {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				c := exec.Command("sh", "-c", "echo noise of the login shell; "+cmd.Command)
				c.Env = []string{"HOME=" + a.home, "PATH=" + os.Getenv("PATH")}
				c.Stdin, c.Stdout, c.Stderr = ch, ch, ch.Stderr()
				status := uint32(0)
				if c.Run() != nil {
					status = 1
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			}
		}()
	}
}

// keySetupRig is the server with one signed-in user and a saved host with
// password sign-in, whose key is trusted.
type keySetupRig struct {
	sys    *system
	dir    string
	host   *sshAccount
	hostID string
	user   principal.Principal
	peer   *protocoltest.Peer
	routes map[string]protocol.Route
}

func newKeySetupRig(t *testing.T) *keySetupRig {
	t.Helper()
	dir := t.TempDir()
	sys, ts := openTestSystem(t, map[string]string{"DATA_DIR": dir, "AUTOMATION_ENABLED": "true"})
	signUp(t, ts.URL, "olivia", setupPassword)
	enableCredentials(t, sys)
	r := &keySetupRig{sys: sys, dir: dir, host: startSSHAccount(t), routes: map[string]protocol.Route{}}
	r.user = principal.Principal{UserID: 1, Username: "olivia", Secure: true}
	if err := sys.db.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT id FROM session_sessions WHERE user_id = 1`).Scan(&r.user.SessionID)
	}); err != nil {
		t.Fatal(err)
	}
	r.peer = protocoltest.NewPeer(t, r.user)
	setup := keysetupService(sys)
	for _, route := range append(setup.Routes(), sys.terminal.Routes()...) {
		r.routes[route.Type] = route
	}
	saver := &shareRig{sys: sys, host: &sshHost{addr: r.host.addr}}
	saver.saveHost(t, "root", "host-secret")
	r.hostID = saver.hostID
	return r
}

// answer accepts every host key and banner prompt until the test ends.
func (r *keySetupRig) answer(t *testing.T, accept bool) {
	ctx := principal.With(t.Context(), r.user)
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	wg.Go(func() {
		for seen := 0; ctx.Err() == nil; time.Sleep(5 * time.Millisecond) {
			prompts := r.peer.Events(protocol.TypePromptHostKey, protocol.TypePromptBanner)
			for ; seen < len(prompts); seen++ {
				kind := protocol.PromptKindHostKey
				if prompts[seen].Type == protocol.TypePromptBanner {
					kind = protocol.PromptKindBanner
				}
				var p struct {
					ID string `json:"prompt_id"`
				}
				_ = json.Unmarshal(prompts[seen].Payload, &p, json.RejectUnknownMembers(false))
				_, _ = protocoltest.Call(ctx, r.routes[protocol.TypePromptAnswer], r.peer, protocol.PromptAnswer{PromptID: p.ID, Kind: kind, Accepted: accept})
			}
		}
	})
}

func (r *keySetupRig) grant(t *testing.T) string {
	t.Helper()
	in, err := r.sys.stepup.Begin(t.Context(), r.user, principal.ActionKeyUpload, "1", "account")
	if err != nil {
		t.Fatal(err)
	}
	if in.Grant != "" {
		return in.Grant
	}
	grant, err := r.sys.stepup.Prove(t.Context(), r.user, in.Intent, stepup.Proof{Method: "password", Secret: setupPassword})
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func (r *keySetupRig) run(t *testing.T, req protocol.KeySetupRun) (protocol.KeySetupDone, *protocol.Error) {
	t.Helper()
	req.RequestID, req.ProfileID = "setup", r.hostID
	raw, perr := protocoltest.Call(principal.With(t.Context(), r.user), r.routes[protocol.TypeKeySetupRun], r.peer, req)
	var out protocol.KeySetupDone
	if perr == nil {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
	}
	return out, perr
}

func (r *keySetupRig) record(t *testing.T) map[string]jsontext.Value {
	t.Helper()
	list, err := r.sys.hosts.Profiles(principal.With(t.Context(), r.user), 1)
	if err != nil || len(list) != 1 {
		t.Fatalf("%d hosts, %v", len(list), err)
	}
	var rec map[string]jsontext.Value
	if err := json.Unmarshal(list[0], &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

// unchanged checks that a failed run left nothing behind.
func (r *keySetupRig) unchanged(t *testing.T, keysBefore string) {
	t.Helper()
	if rec := r.record(t); string(rec["auth_type"]) != `"password"` {
		t.Errorf("the host signs in with %s", rec["auth_type"])
	}
	if got := r.host.keys(t); got != keysBefore {
		t.Errorf("authorized_keys is %q, want %q", got, keysBefore)
	}
	if keys, err := r.sys.vault.List(principal.With(t.Context(), r.user)); err != nil || len(keys) != 0 {
		t.Errorf("stored keys %v %v", keys, err)
	}
	if _, err := r.target(t); err != nil {
		t.Errorf("the saved password: %v", err)
	}
}

func (r *keySetupRig) target(t *testing.T) (any, error) {
	return r.sys.terminal.Target(principal.With(t.Context(), r.user), 1, protocol.OpenTarget{ProfileID: r.hostID, SavedPassword: true})
}

func (r *keySetupRig) auditLog(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, "logs", "security_audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeKeys(t *testing.T, a *sshAccount, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(a.keysFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.keysFile(), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

const otherKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl other"

// End to end: a saved password host gets a new key, the host keeps its
// other keys, and the saved host signs in with the key afterwards.
func TestKeySetupThroughTheServer(t *testing.T) {
	r := newKeySetupRig(t)
	r.answer(t, true)
	r.host.set(func() { r.host.banner = "Authorized use only" })
	writeKeys(t, r.host, otherKey) // without a line end

	if _, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true}); perr == nil || perr.Code != fault.StepUpRequired {
		t.Fatalf("without a grant: %+v", perr)
	}
	if len(r.host.logins) != 0 {
		t.Fatal("connected before the step-up")
	}
	grant := r.grant(t)
	if _, perr := r.run(t, protocol.KeySetupRun{Password: "wrong", StepUp: grant}); perr == nil || perr.Code != fault.AuthFailed {
		t.Fatalf("wrong password: %+v", perr)
	}
	r.unchanged(t, otherKey)
	// The wrong password did not spend the grant.
	out, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: grant})
	if perr != nil || out.Outcome != protocol.KeySetupSwitched {
		t.Fatalf("run: %+v %+v", out, perr)
	}
	if want := otherKey + "\n" + out.AuthorizedKey + "\n"; r.host.keys(t) != want {
		t.Errorf("authorized_keys is %q, want %q", r.host.keys(t), want)
	}
	if !strings.HasPrefix(out.AuthorizedKey, "ssh-ed25519 ") || !strings.HasSuffix(out.AuthorizedKey, " webssh-"+out.KeyID) {
		t.Errorf("line %q", out.AuthorizedKey)
	}
	rec := r.record(t)
	if string(rec["auth_type"]) != `"key"` || string(rec["key_id"]) != strconv.Quote(out.KeyID) || out.KeyName != "Box" {
		t.Errorf("host %s %s, key %q", rec["auth_type"], rec["key_id"], out.KeyName)
	}
	if out.UnusedCredentialID == "" {
		t.Error("the saved password nothing uses is not named")
	}
	if got := strings.Join(r.host.logins, " "); got != "password key" {
		t.Errorf("sign-ins %q", got)
	}
	var steps []string
	for _, e := range r.peer.Events(protocol.TypeKeySetupStep) {
		var s protocol.KeySetupStep
		_ = json.Unmarshal(e.Payload, &s)
		steps = append(steps, s.Step)
	}
	if got := strings.Join(steps, " "); got != "connect connect key install verify save" {
		t.Errorf("steps %q", got)
	}
	if n := len(r.peer.Events(protocol.TypePromptBanner)); n != 1 {
		t.Errorf("%d banner prompts, want 1", n)
	}
	if log := r.auditLog(t); !strings.Contains(log, "SSH_KEY_SETUP |") || !strings.Contains(log, "SSH_KEY_SETUP_FAILED") || strings.Contains(log, "host-secret") {
		t.Errorf("audit log:\n%s", log)
	}
	if _, perr := r.run(t, protocol.KeySetupRun{StepUp: r.grant(t)}); perr == nil || perr.Details["reason"] != "key_setup_done" {
		t.Errorf("a second run: %+v", perr)
	}
}

func TestKeySetupTakesBackAFailedRun(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*sshAccount)
		code   fault.Code
		reason string
	}{
		"key sign-in is off": {func(a *sshAccount) { a.noKeys = true }, fault.Conflict, "key_setup_rejected"},
		"others may write to the home": {func(a *sshAccount) {
			a.noKeys = true
			_ = os.Chmod(a.home, 0o777)
		}, fault.Conflict, "key_setup_home"},
		"the key may run nothing": {func(a *sshAccount) { a.keyOnly = true }, fault.Conflict, "key_setup_rejected"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeySetupRig(t)
			r.answer(t, true)
			writeKeys(t, r.host, otherKey+"\n")
			r.host.set(func() { tc.change(r.host) })
			_, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: r.grant(t)})
			if perr == nil || perr.Code != tc.code || perr.Details["reason"] != tc.reason {
				t.Fatalf("%+v", perr)
			}
			if perr.Details["key_left_on_host"] != nil {
				t.Error("reports a key left on the host")
			}
			r.unchanged(t, otherKey+"\n")
		})
	}
}

// A line that cannot be removed again is reported, and its key is gone.
func TestKeySetupReportsAKeyLeftOnTheHost(t *testing.T) {
	r := newKeySetupRig(t)
	r.answer(t, true)
	r.host.set(func() { r.host.noKeys = true })
	ctx := principal.With(t.Context(), r.user)
	setup := keysetupService(r.sys)
	setup.Dialer = hookedDialer{setup.Dialer, func() { r.host.set(func() { r.host.noShell = true }) }}
	_, perr := protocoltest.Call(ctx, setup.Routes()[0], r.peer, protocol.KeySetupRun{RequestID: "setup", ProfileID: r.hostID, SavedPassword: true, StepUp: r.grant(t)})
	if perr == nil || perr.Details["key_left_on_host"] != true || perr.Details["reason"] != "key_setup_rejected" {
		t.Fatalf("%+v", perr)
	}
	if keys, err := r.sys.vault.List(ctx); err != nil || len(keys) != 0 {
		t.Errorf("stored keys %v %v", keys, err)
	}
	if log := r.auditLog(t); !strings.Contains(log, "key_left_on_host=True") {
		t.Errorf("audit log:\n%s", log)
	}
}

// hookedDialer runs beforeKey before the check with the key.
type hookedDialer struct {
	keysetup.Dialer
	beforeKey func()
}

func (d hookedDialer) Dial(ctx context.Context, t client.Target, ix client.Interaction) (*client.Conn, error) {
	if t.Hop.Auth.KeyID != "" {
		d.beforeKey()
	}
	return d.Dialer.Dial(ctx, t, ix)
}

// The user cancels while the host key is asked, and while the key is
// checked; the page's cancel only reaches its own run.
func TestKeySetupCancel(t *testing.T) {
	r := newKeySetupRig(t)
	ctx := principal.With(t.Context(), r.user)
	cancel := func(peer protocol.Peer, id string) *protocol.Error {
		_, perr := protocoltest.Call(ctx, r.routes[protocol.TypeKeySetupCancel], peer, protocol.KeySetupCancel{RequestID: id})
		return perr
	}
	waitFor := func(typ string) {
		for deadline := time.Now().Add(10 * time.Second); len(r.peer.Events(typ)) == 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Errorf("no %s", typ)
				return
			}
		}
	}
	grant := r.grant(t)
	var wg sync.WaitGroup
	wg.Go(func() {
		waitFor(protocol.TypePromptHostKey)
		if perr := cancel(protocoltest.NewPeer(t, r.user), "setup"); perr == nil {
			t.Error("another connection cancelled the run")
		}
		if _, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: grant}); perr == nil || perr.Details["reason"] != "key_setup_running" {
			t.Errorf("a second run beside the first: %+v", perr)
		}
		if perr := cancel(r.peer, "setup"); perr != nil {
			t.Errorf("cancel: %+v", perr)
		}
	})
	if _, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: grant}); perr == nil || perr.Code != fault.Cancelled {
		t.Errorf("cancelled at the host key: %+v", perr)
	}
	wg.Wait()
	r.unchanged(t, "")

	r.answer(t, true)
	r.host.set(func() {
		r.host.onLogin = func(method string) {
			if method == "key" {
				_ = cancel(r.peer, "setup")
			}
		}
	})
	if _, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: grant}); perr == nil || perr.Code != fault.Cancelled {
		t.Errorf("cancelled at the check: %+v", perr)
	}
	r.unchanged(t, "")
}

// Without a shell the user adds the key by hand; WebSSH then only checks
// it, and only the key counts.
func TestKeySetupByHand(t *testing.T) {
	r := newKeySetupRig(t)
	r.answer(t, true)
	r.host.set(func() { r.host.noShell = true })
	out, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: r.grant(t)})
	if perr != nil || out.Outcome != protocol.KeySetupManual || out.AuthorizedKey == "" {
		t.Fatalf("%+v %+v", out, perr)
	}
	if rec := r.record(t); string(rec["auth_type"]) != `"password"` {
		t.Fatal("the host was changed already")
	}
	check := protocol.KeySetupRun{SavedPassword: true, KeyID: out.KeyID, Installed: true}
	if _, perr := r.run(t, check); perr == nil || perr.Details["reason"] != "key_setup_rejected" {
		t.Fatalf("before the key is on the host: %+v", perr)
	}
	writeKeys(t, r.host, out.AuthorizedKey+"\n")
	if out, perr = r.run(t, check); perr != nil || out.Outcome != protocol.KeySetupSwitched {
		t.Fatalf("%+v %+v", out, perr)
	}
}

// A key that is stored already needs no step-up, and a line that is on
// the host already is neither doubled nor removed.
func TestKeySetupWithAStoredKey(t *testing.T) {
	r := newKeySetupRig(t)
	r.answer(t, true)
	ctx := principal.With(t.Context(), r.user)
	key, err := r.sys.vault.Generate(ctx, "Box", true, r.grant(t))
	if err != nil || !strings.HasPrefix(key.AuthorizedKey, "ssh-rsa ") {
		t.Fatalf("%+v %v", key, err)
	}
	if second, err := r.sys.vault.Generate(ctx, "Box", false, r.grant(t)); err != nil || second.Name != "Box 2" {
		t.Fatalf("a taken name: %+v %v", second, err)
	}
	line := key.AuthorizedKey + " laptop\n"
	writeKeys(t, r.host, line)
	r.host.set(func() { r.host.noKeys = true })
	if _, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, KeyID: key.ID}); perr == nil || perr.Details["reason"] != "key_setup_rejected" {
		t.Fatalf("%+v", perr)
	}
	r.host.set(func() { r.host.noKeys = false })
	if out, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, KeyID: key.ID}); perr != nil || out.KeyID != key.ID {
		t.Fatalf("%+v %+v", out, perr)
	}
	if got := r.host.keys(t); got != line {
		t.Errorf("authorized_keys is %q, want %q", got, line)
	}
}

// After the wizard the host form can take the saved password back: the
// target it confirms is the host as a password host, without the key.
func TestKeySetupBackToTheSavedPassword(t *testing.T) {
	r := newKeySetupRig(t)
	r.answer(t, true)
	out, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: r.grant(t)})
	if perr != nil || out.UnusedCredentialID == "" {
		t.Fatalf("%+v %+v", out, perr)
	}
	ctx := principal.With(t.Context(), r.user)
	assign := func(keyID any) error {
		host := map[string]any{"name": "Box", "host": r.host.addr.IP.String(), "port": r.host.addr.Port, "username": "root", "auth_type": "password", "key_id": keyID}
		resource := maps.Clone(host)
		resource["id"] = r.hostID
		payload := map[string]any{"resource_id": r.hostID, "credential_id": out.UnusedCredentialID, "confirm_target": true, "resource": resource, "target": host}
		mutation := maps.Clone(payload)
		mutation["method"] = vault.MethodAssign
		body, _ := json.Marshal(map[string]any{"operation": "native", "mutation": mutation})
		prepared, err := r.sys.vault.Prepare(ctx, body)
		if err != nil {
			return err
		}
		var in struct {
			Intent string `json:"intent"`
		}
		_ = json.Unmarshal(prepared, &in)
		step, err := r.sys.stepup.Begin(ctx, r.user, principal.ActionCredentialsVault, in.Intent, "account")
		if err != nil {
			return err
		}
		grant := step.Grant
		if grant == "" {
			if grant, err = r.sys.stepup.Prove(ctx, r.user, step.Intent, stepup.Proof{Method: "password", Secret: setupPassword}); err != nil {
				return err
			}
		}
		payload["intent"] = in.Intent
		body, _ = json.Marshal(payload)
		_, err = r.sys.vault.Apply(ctx, vault.MethodAssign, "", body, grant)
		return err
	}
	if err := assign(out.KeyID); fault.CodeOf(err) != fault.CredentialTargetChanged || string(r.record(t)["auth_type"]) != `"key"` {
		t.Fatalf("a target that still names the key: %v, host %s", err, r.record(t)["auth_type"])
	}
	if err := assign(nil); err != nil {
		t.Fatal(err)
	}
	if rec := r.record(t); string(rec["auth_type"]) != `"password"` || string(rec["key_id"]) != "null" {
		t.Errorf("host %s %s", rec["auth_type"], rec["key_id"])
	}
	pw, err := savedPasswords{r.sys.vault}.Password(ctx, 1, r.hostID)
	if err != nil || pw != "host-secret" {
		t.Errorf("saved password %q %v", pw, err)
	}
}

// A host that was moved while the run went on keeps its password.
func TestKeySetupRefusesAChangedHost(t *testing.T) {
	r := newKeySetupRig(t)
	r.answer(t, true)
	r.host.set(func() {
		r.host.onLogin = func(method string) {
			if method == "key" {
				saver := &shareRig{sys: r.sys, host: &sshHost{addr: r.host.addr}, hostID: r.hostID}
				saver.saveHost(t, "admin", "")
			}
		}
	})
	if _, perr := r.run(t, protocol.KeySetupRun{SavedPassword: true, StepUp: r.grant(t)}); perr == nil || perr.Details["reason"] != "key_setup_host_changed" {
		t.Fatalf("%+v", perr)
	}
	if rec := r.record(t); string(rec["auth_type"]) != `"password"` || r.host.keys(t) != "" {
		t.Errorf("host %s, authorized_keys %q", rec["auth_type"], r.host.keys(t))
	}
}
