package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"maps"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
)

func TestPassword(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(s), nil)
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_, err = d.Dial(t.Context(), target(s, "u", Auth{Password: "wrong"}), nil)
	if role, code := hopOf(t, err); role != RoleTarget || code != fault.AuthFailed || fault.DetailsOf(err)["hop"] != "target" {
		t.Fatalf("wrong password: %s %s", role, code)
	}
	if _, _, msg := fault.Status(err); strings.Contains(msg, "denied") {
		t.Fatalf("message leaks server text: %q", msg)
	}
	if calls != 2 {
		t.Fatalf("password sent %d times, want once per dial", calls)
	}
}

func kiServer(prompts []string, answers []string, password *int) *ssh.ServerConfig {
	return &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			for i, p := range prompts {
				got, err := ask("", "", []string{p}, []bool{false})
				if err != nil {
					return nil, err
				}
				if len(got) != 1 || got[0] != answers[i] {
					return nil, errors.New("wrong answer")
				}
			}
			return nil, nil
		},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			if password != nil {
				*password++
			}
			return nil, errors.New("password method refused")
		},
	}
}

// The password answers the first hidden keyboard-interactive prompt when
// the server does not offer the password method.
func TestKeyboardInteractiveFallback(t *testing.T) {
	cfg := kiServer([]string{"Password: "}, []string{"pw"}, nil)
	cfg.PasswordCallback = nil
	s := startServer(t, cfg)
	d, _ := newDialer(trusting(s), nil)
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), &prompts{})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// A second prompt (a one-time code) is not answered with anything: an
// attended connection ends with interaction_required and says that the
// host asks for further input, an unattended one with the plain code.
func TestSecondPromptNeedsTheUser(t *testing.T) {
	cfg := kiServer([]string{"Password: ", "Verification code: "}, []string{"pw", "123456"}, nil)
	cfg.PasswordCallback = nil
	s := startServer(t, cfg)
	d, _ := newDialer(trusting(s), nil)
	_, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), &prompts{})
	if _, code := hopOf(t, err); code != fault.InteractionRequired {
		t.Fatalf("attended: %v", err)
	}
	if fe, _ := fault.From(err); !strings.Contains(fe.Message, "one-time code") || strings.Contains(fe.Message, "preview") {
		t.Fatalf("attended message %q", fe.Message)
	}
	_, err = d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if _, code := hopOf(t, err); code != fault.InteractionRequired {
		t.Fatalf("unattended: %v", err)
	}
}

// After a failed password the same secret is not offered again through
// keyboard-interactive (paramiko fell back only when the password method
// was not allowed).
func TestNoKeyboardInteractiveAfterFailedPassword(t *testing.T) {
	kiCalls := 0
	cfg := kiServer([]string{"Password: "}, []string{"never"}, nil)
	ki := cfg.KeyboardInteractiveCallback
	cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		kiCalls++
		return ki(c, ask)
	}
	s := startServer(t, cfg)
	d, _ := newDialer(trusting(s), nil)
	_, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), &prompts{})
	if _, code := hopOf(t, err); code != fault.AuthFailed || kiCalls != 0 {
		t.Fatalf("got %v after %d keyboard-interactive attempts", err, kiCalls)
	}
}

// After an answered prompt the password is never sent, even when the
// server then lists the password method (Warpgate drops
// keyboard-interactive after a rejected answer). Same for a rejected
// answer followed by keyboard-interactive again.
func TestNoMethodAfterAnsweredPrompt(t *testing.T) {
	plan := &authPlan{ctx: t.Context(), password: "pw", attended: true, answered: true}
	for _, c := range []*ssh.ClientAuthContext{
		{AllowedMethods: []string{"password"}, TriedMethods: []string{"none", "keyboard-interactive"}},
		{AllowedMethods: []string{"keyboard-interactive", "password"}, TriedMethods: []string{"none", "keyboard-interactive"}},
	} {
		if m, err := plan.next(c); m != nil || !errors.Is(err, errAuthExhausted) {
			t.Errorf("%+v: method %v, err %v", c, m, err)
		}
	}
	// The same server shape end to end: keyboard-interactive only, the
	// answer is rejected, the password callback is never reached.
	passwordCalls := 0
	cfg := kiServer([]string{"Password: "}, []string{"other"}, &passwordCalls)
	cfg.PasswordCallback = nil
	s := startServer(t, cfg)
	d, _ := newDialer(trusting(s), nil)
	_, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), &prompts{})
	if _, code := hopOf(t, err); code != fault.AuthFailed || passwordCalls != 0 {
		t.Fatalf("got %v, %d password attempts", err, passwordCalls)
	}
}

func TestPromptRoundsAreBounded(t *testing.T) {
	rounds := 0
	s := startServer(t, &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			for {
				rounds++
				if _, err := ask("", "", nil, nil); err != nil {
					return nil, err
				}
			}
		},
	})
	d, _ := newDialer(trusting(s), nil)
	_, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), &prompts{})
	if _, code := hopOf(t, err); code != fault.AuthFailed || rounds != maxPromptRounds+1 {
		t.Fatalf("got %v after %d rounds", err, rounds)
	}
}

func clientKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestPublicKeyThenPassword(t *testing.T) {
	key := clientKey(t)
	s := startServer(t, &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) != string(key.PublicKey().Marshal()) {
				return nil, errors.New("unknown key")
			}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
					if string(pw) == "pw" {
						return nil, nil
					}
					return nil, errors.New("no")
				},
			}}
		},
	})
	d, _ := newDialer(trusting(s), keyMap{"k1": key})
	c, err := d.Dial(t.Context(), target(s, "u", Auth{KeyID: "k1", Password: "pw"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	// Key only: the second factor needs the user.
	_, err = d.Dial(t.Context(), target(s, "u", Auth{KeyID: "k1"}), &prompts{})
	if _, code := hopOf(t, err); code != fault.InteractionRequired {
		t.Fatalf("key only: %v", err)
	}
	_, err = d.Dial(t.Context(), target(s, "u", Auth{KeyID: "missing"}), nil)
	if _, code := hopOf(t, err); code != fault.NotFound {
		t.Fatalf("missing key: %v", err)
	}
}

// Without an Interaction an unknown host key is refused and nothing
// is recorded (no silent trust on first use).
func TestUnknownHostKeyUnattended(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	hk := trusting()
	d, _ := newDialer(hk, nil)
	_, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if _, code := hopOf(t, err); code != fault.HostKeyNotAccepted || hk.recorded != 0 || calls != 0 {
		t.Fatalf("got %v, %d recorded, %d password attempts", err, hk.recorded, calls)
	}
}

func TestHostKeyPrompt(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	tgt := target(s, "u", Auth{Password: "pw"})

	hk := trusting()
	d, _ := newDialer(hk, nil)
	for name, ix := range map[string]*prompts{"declined": {}, "failed": {accept: true, err: errors.New("ui gone")}} {
		_, err := d.Dial(t.Context(), tgt, ix)
		if _, code := hopOf(t, err); code != fault.HostKeyNotAccepted || hk.recorded != 0 || len(ix.hostKeys) != 1 {
			t.Fatalf("%s: %v, %d recorded", name, err, hk.recorded)
		}
	}

	ix := &prompts{accept: true}
	c, err := d.Dial(t.Context(), tgt, ix)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	q := ix.hostKeys[0]
	if hk.recorded != 1 || q.Role != RoleTarget || q.Host != "127.0.0.1" || q.Port != s.port || q.KeyType != ssh.KeyAlgoED25519 || q.Fingerprint != ssh.FingerprintSHA256(s.hostKey) {
		t.Fatalf("prompt %+v, %d recorded", q, hk.recorded)
	}
	// Known now: no second prompt.
	c, err = d.Dial(t.Context(), tgt, ix)
	if err != nil || len(ix.hostKeys) != 1 {
		t.Fatalf("second dial: %v, %d prompts", err, len(ix.hostKeys))
	}
	_ = c.Close()

	// A changed key is refused without a prompt.
	hk.keys[joinHostPort(s.host, s.port)] = clientKey(t).PublicKey()
	if _, err := d.Dial(t.Context(), tgt, ix); fault.CodeOf(err) != fault.HostKeyChanged || len(ix.hostKeys) != 1 {
		t.Fatalf("changed: %v", err)
	}
	// Another session recorded a different key meanwhile.
	race := trusting()
	race.recordErr = fault.New(fault.HostKeyChanged, "")
	d, _ = newDialer(race, nil)
	if _, err := d.Dial(t.Context(), tgt, &prompts{accept: true}); fault.CodeOf(err) != fault.HostKeyChanged {
		t.Fatalf("record race: %v", err)
	}
	// A store that cannot be read refuses the connection.
	broken := trusting()
	broken.knownErr = fault.New(fault.StorageError, "line 2")
	d, _ = newDialer(broken, nil)
	if _, err := d.Dial(t.Context(), tgt, &prompts{accept: true}); fault.CodeOf(err) != fault.StorageError {
		t.Fatalf("broken store: %v", err)
	}
}

// A changed key is refused with the key the server presented, in the
// format of the first-use prompt, and the hop that presented it.
func TestChangedHostKeyCarriesThePresentedKey(t *testing.T) {
	calls := 0
	inner := startServer(t, passwordServer("in", "pw", &calls))
	outer := startServer(t, passwordServer("out", "pw", &calls))
	hk := trusting(inner, outer)
	d, _ := newDialer(hk, nil)

	stale := clientKey(t).PublicKey()
	hk.keys[joinHostPort(inner.host, inner.port)] = stale
	_, err := d.Dial(t.Context(), target(inner, "in", Auth{Password: "pw"}), &prompts{accept: true})
	want := map[string]any{"hop": "target", "key_type": ssh.KeyAlgoED25519, "fingerprint": ssh.FingerprintSHA256(inner.hostKey)}
	if role, code := hopOf(t, err); role != RoleTarget || code != fault.HostKeyChanged || !maps.Equal(fault.DetailsOf(err), want) {
		t.Fatalf("target: %s %s %v", role, code, fault.DetailsOf(err))
	}
	if _, _, message := fault.Status(err); message != fault.HostKeyChanged.DefaultMessage() {
		t.Fatalf("message changed: %q", message)
	}

	hk.keys[joinHostPort(inner.host, inner.port)] = inner.hostKey
	hk.keys[joinHostPort(outer.host, outer.port)] = stale
	tgt := Target{Owner: 1,
		Jumps: []Hop{{Host: outer.host, Port: outer.port, User: "out", Auth: Auth{Password: "pw"}}},
		Hop:   Hop{Host: inner.host, Port: inner.port, User: "in", Auth: Auth{Password: "pw"}},
	}
	_, err = d.Dial(t.Context(), tgt, &prompts{accept: true})
	want = map[string]any{"hop": "jump_host", "key_type": ssh.KeyAlgoED25519, "fingerprint": ssh.FingerprintSHA256(outer.hostKey)}
	if role, code := hopOf(t, err); role != RoleJump || code != fault.HostKeyChanged || !maps.Equal(fault.DetailsOf(err), want) {
		t.Fatalf("jump host: %s %s %v", role, code, fault.DetailsOf(err))
	}
	if calls != 0 {
		t.Fatalf("%d password attempts after a refused key", calls)
	}
}

// fail keeps the details of a classified cause and still names the hop
// of a refused sign-in.
func TestFailKeepsDetailsOfTheCause(t *testing.T) {
	cause := fault.New(fault.AuthFailed, "")
	cause.Details = map[string]any{"extra": "x"}
	err := fail(t.Context(), RoleJump, false, cause)
	if got := fault.DetailsOf(err); !maps.Equal(got, map[string]any{"extra": "x", "hop": "jump_host"}) {
		t.Fatalf("details %v", got)
	}
	if cause.Details["hop"] != nil {
		t.Fatal("the cause was changed")
	}
	if got := fault.DetailsOf(fail(t.Context(), RoleTarget, false, fault.New(fault.HostKeyRevoked, ""))); got != nil {
		t.Fatalf("details without a cause detail: %v", got)
	}
}

// Cancelling while the user is asked ends the attempt at once; the time
// the prompt is open does not count against the handshake budget.
func TestCancelDuringPrompt(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(), nil)
	d.HandshakeTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(600*time.Millisecond, cancel)
	start := time.Now()
	_, err := d.Dial(ctx, target(s, "u", Auth{Password: "pw"}), &prompts{block: true})
	if _, code := hopOf(t, err); code != fault.Cancelled {
		t.Fatalf("got %v", err)
	}
	if took := time.Since(start); took < 500*time.Millisecond || took > 3*time.Second {
		t.Fatalf("took %v", took)
	}
}

func bannerServer(banner string) *ssh.ServerConfig {
	calls := 0
	cfg := passwordServer("u", "pw", &calls)
	cfg.BannerCallback = func(ssh.ConnMetadata) string { return banner }
	return cfg
}

func TestBanner(t *testing.T) {
	s := startServer(t, bannerServer("  Authorized use only.\r\nLine 2\x1b[31m\x07\u200b\tend  \n"))
	d, _ := newDialer(trusting(s), nil)
	ix := &prompts{banner: true}
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), ix)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(ix.banners) != 1 || ix.banners[0].Banner != "Authorized use only.\nLine 2[31m\tend" || ix.banners[0].Role != RoleTarget {
		t.Fatalf("banner %+v", ix.banners)
	}
	for name, ix := range map[string]Interaction{"declined": &prompts{}, "unattended": nil} {
		if _, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), ix); fault.CodeOf(err) != fault.BannerDeclined {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := sanitizeBanner(strings.Repeat("x", 2*maxBannerChars)); len(got) != maxBannerChars {
		t.Fatalf("banner not bounded: %d", len(got))
	}
}

func TestJumpChain(t *testing.T) {
	calls := 0
	inner := startServer(t, passwordServer("in", "pw2", &calls))
	middle := startServer(t, passwordServer("mid", "pw1", &calls))
	outer := startServer(t, passwordServer("out", "pw0", &calls))
	d, n := newDialer(trusting(), nil)
	ix := &prompts{accept: true}
	tgt := Target{Owner: 1,
		Jumps: []Hop{
			{Host: outer.host, Port: outer.port, User: "out", Auth: Auth{Password: "pw0"}},
			{Host: middle.host, Port: middle.port, User: "mid", Auth: Auth{Password: "pw1"}},
		},
		Hop: Hop{Host: inner.host, Port: inner.port, User: "in", Auth: Auth{Password: "pw2"}},
	}
	c, err := d.Dial(t.Context(), tgt, ix)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if len(ix.hostKeys) != 3 || ix.hostKeys[0].Role != RoleJump || ix.hostKeys[2].Role != RoleTarget {
		t.Fatalf("prompts %+v", ix.hostKeys)
	}
	if len(n.dials) != 1 || !strings.HasPrefix(n.dials[0], "ssh-relay ") {
		t.Fatalf("the first jump host must be dialled as a relay: %v", n.dials)
	}
	if len(outer.forward) != 1 || len(middle.forward) != 1 {
		t.Fatalf("forwarded %v %v", outer.forward, middle.forward)
	}
	// A wrong password on the jump host names the jump host.
	tgt.Jumps[1].Auth.Password = "wrong"
	_, err = d.Dial(t.Context(), tgt, ix)
	if role, code := hopOf(t, err); role != RoleJump || code != fault.AuthFailed || fault.DetailsOf(err)["hop"] != "jump_host" {
		t.Fatalf("jump failure: %s %s", role, code)
	}
	// The target behind the jump host is not reachable.
	tgt.Jumps = tgt.Jumps[:1]
	tgt.Hop.Port = 1
	_, err = d.Dial(t.Context(), tgt, ix)
	if role, code := hopOf(t, err); role != RoleTarget || code != fault.ChannelRejected {
		t.Fatalf("unreachable target: %s %s (%v)", role, code, err)
	}
}

// A jump host that does not forward by policy gets its own code; one that
// cannot reach the next hop keeps channel_rejected (TestJumpChain).
func TestJumpForwardingRefused(t *testing.T) {
	calls := 0
	inner := startServer(t, passwordServer("in", "pw", &calls))
	jump := startServer(t, passwordServer("jump", "pw", &calls))
	d, _ := newDialer(trusting(jump, inner), nil)
	tgt := Target{Owner: 1,
		Jumps: []Hop{{Host: jump.host, Port: jump.port, User: "jump", Auth: Auth{Password: "pw"}}},
		Hop:   Hop{Host: inner.host, Port: inner.port, User: "in", Auth: Auth{Password: "pw"}},
	}
	for _, tc := range []struct {
		reason ssh.RejectionReason
		code   fault.Code
	}{
		{ssh.Prohibited, fault.JumpForwardingRefused},
		{ssh.UnknownChannelType, fault.JumpForwardingRefused},
		{ssh.ConnectionFailed, fault.ChannelRejected},
		{ssh.ResourceShortage, fault.ChannelRejected},
	} {
		jump.mu.Lock()
		jump.refuse = tc.reason
		jump.mu.Unlock()
		_, err := d.Dial(t.Context(), tgt, nil)
		if _, code := hopOf(t, err); code != tc.code {
			t.Errorf("reason %v: code %s, want %s (%v)", tc.reason, code, tc.code, err)
		}
		if _, _, message := fault.Status(err); strings.Contains(message, "REMOTE-SUPPLIED-TEXT") {
			t.Errorf("reason %v: remote text in %q", tc.reason, message)
		}
	}
}

func TestValidate(t *testing.T) {
	d, n := newDialer(trusting(), nil)
	hop := Hop{Host: "h.test", Port: 22, User: "u", Auth: Auth{Password: "x"}}
	for name, tgt := range map[string]Target{
		"no owner":       {Hop: hop},
		"jump and proxy": {Owner: 1, Hop: hop, Jumps: []Hop{hop}, Proxy: &SOCKS{Host: "p", Port: 1080}},
		"too many jumps": {Owner: 1, Hop: hop, Jumps: []Hop{hop, hop, hop, hop, hop}},
		"no user":        {Owner: 1, Hop: Hop{Host: "h", Port: 22, Auth: Auth{Password: "x"}}},
		"bad port":       {Owner: 1, Hop: Hop{Host: "h", Port: 0, User: "u", Auth: Auth{Password: "x"}}},
		"no auth":        {Owner: 1, Hop: Hop{Host: "h", Port: 22, User: "u"}},
		"bad host":       {Owner: 1, Hop: Hop{Host: "bad_host", Port: 22, User: "u", Auth: Auth{Password: "x"}}},
		"pattern zone":   {Owner: 1, Hop: Hop{Host: "::ffff:127.0.0.1%x,*", Port: 22, User: "u", Auth: Auth{Password: "x"}}},
		"jump zone":      {Owner: 1, Hop: hop, Jumps: []Hop{{Host: "fe80::1%a b", Port: 22, User: "u", Auth: Auth{Password: "x"}}}},
		"no key source":  {Owner: 1, Hop: Hop{Host: "h", Port: 22, User: "u", Auth: Auth{KeyID: "k"}}},
	} {
		if _, err := d.Dial(t.Context(), tgt, nil); err == nil || fault.CodeOf(err) == fault.Internal {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (&Dialer{}).Dial(t.Context(), Target{Owner: 1, Hop: hop}, nil); fault.CodeOf(err) != fault.InvalidRequest {
		t.Errorf("unconfigured dialer: %v", err)
	}
	if len(n.dials) != 0 {
		t.Fatalf("dialled %v", n.dials)
	}
}

func TestShell(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(s), nil)
	sh, err := d.OpenShell(t.Context(), target(s, "u", Auth{Password: "pw"}), nil, 24, 80)
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Resize(43, 132); err != nil {
		t.Fatal(err)
	}
	if err := sh.Resize(0, 80); err == nil {
		t.Fatal("zero rows accepted")
	}
	if _, err := io.WriteString(sh, "hello\nexit\n"); err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(sh)
	if !strings.Contains(string(out), "hello") {
		t.Fatalf("output %q", out)
	}
	if err := sh.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if err := sh.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// The server handles channel requests apart from the data; wait until
	// it has seen all of them.
	select {
	case <-s.sessionDone:
	case <-time.After(10 * time.Second):
		t.Fatal("server did not finish the session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.resizes) != 1 || s.resizes[0] != [2]uint32{132, 43} {
		t.Fatalf("window changes %v", s.resizes)
	}
	// The browser terminal draws text only, so the pixel size stays
	// unknown (zero, as RFC 4254 allows); programs that would send images
	// for a known size print text instead.
	if s.pty.Term != "xterm-256color" || s.pty.Columns != 80 || s.pty.Rows != 24 || s.pty.Width != 0 || s.pty.Height != 0 {
		t.Fatalf("pty-req %+v", s.pty)
	}
	// ECHO on, 38400 baud both ways, TTY_OP_END: the modes x/crypto sent.
	wantModes := string([]byte{ssh.ECHO, 0, 0, 0, 1, ssh.TTY_OP_ISPEED, 0, 0, 0x96, 0, ssh.TTY_OP_OSPEED, 0, 0, 0x96, 0, 0})
	if s.pty.Modes != wantModes {
		t.Fatalf("terminal modes %x, want %x", s.pty.Modes, wantModes)
	}
	if len(s.resizePixels) != 1 || s.resizePixels[0] != [2]uint32{0, 0} {
		t.Fatalf("window change pixels %v", s.resizePixels)
	}
	if _, err := d.OpenShell(t.Context(), target(s, "u", Auth{Password: "pw"}), nil, 0, 0); fault.CodeOf(err) != fault.InvalidValue {
		t.Fatalf("bad size: %v", err)
	}
}

func TestKeepaliveClosesDeadPeer(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(s), nil)
	d.Keepalive = 50 * time.Millisecond
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The server answers keepalives, so the connection stays up.
	time.Sleep(200 * time.Millisecond)
	select {
	case <-c.Done():
		t.Fatal("closed although the peer answers")
	default:
	}
	close(s.silent)
	select {
	case <-c.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("a peer that stopped answering keeps the connection")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close after keepalive failure: %v", err)
	}
}

// After a missed keepalive the connection is reset, so that the kernel
// does not deliver old input later. An ordinary close stays a normal end.
func TestKeepaliveTimeoutDiscardsUnsentInput(t *testing.T) {
	for _, silent := range []bool{true, false} {
		calls := 0
		s := startServer(t, passwordServer("u", "pw", &calls))
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		upstream := joinHostPort(s.host, s.port)
		s.port = l.Addr().(*net.TCPAddr).Port
		ended := make(chan error, 1)
		go func() {
			down, err := l.Accept()
			if err != nil {
				ended <- err
				return
			}
			defer func() { _ = down.Close() }()
			up, err := net.Dial("tcp", upstream)
			if err != nil {
				ended <- err
				return
			}
			defer func() { _ = up.Close() }()
			go func() { _, _ = io.Copy(down, up) }()
			_, err = io.Copy(up, down)
			ended <- err
		}()
		d, _ := newDialer(trusting(s), nil)
		if silent {
			d.Keepalive = 50 * time.Millisecond
		}
		c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
		if err != nil {
			t.Fatal(err)
		}
		if silent {
			close(s.silent)
		} else {
			_ = c.Close()
		}
		select {
		case err := <-ended:
			if reset := errors.Is(err, syscall.ECONNRESET); reset != silent {
				t.Errorf("keepalive missed %v: connection ended with %v", silent, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the connection stayed open")
		}
	}
}

// A server that accepts TCP and never speaks SSH runs into the handshake
// budget.
func TestHandshakeTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	d, _ := newDialer(trusting(), nil)
	d.HandshakeTimeout = 300 * time.Millisecond
	port := l.Addr().(*net.TCPAddr).Port
	start := time.Now()
	_, err = d.Dial(t.Context(), Target{Owner: 1, Hop: Hop{Host: "127.0.0.1", Port: port, User: "u", Auth: Auth{Password: "x"}}}, nil)
	if _, code := hopOf(t, err); code != fault.Timeout {
		t.Fatalf("got %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("took %v", took)
	}
}

// A re-key repeats the host-key check after the handshake context ended.
// The key verified at the first exchange must be accepted again without
// the store or a prompt; another key must not.
func TestRekeyKeepsTheSession(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	hk := trusting()
	d, _ := newDialer(hk, nil)
	d.RekeyThreshold = 512
	ix := &prompts{accept: true}
	sh, err := d.OpenShell(t.Context(), target(s, "u", Auth{Password: "pw"}), ix, 24, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sh.Close() }()
	payload := strings.Repeat("x", 200) + "\n"
	done := make(chan error, 1)
	go func() {
		for range 40 {
			if _, err := io.WriteString(sh, payload); err != nil {
				done <- err
				return
			}
		}
		_, err := io.WriteString(sh, "exit\n")
		done <- err
	}()
	out, _ := io.ReadAll(sh)
	if err := <-done; err != nil {
		t.Fatalf("write after re-key: %v", err)
	}
	if n := strings.Count(string(out), payload); n < 40 {
		t.Fatalf("session broke after re-key: %d of 40 lines echoed", n)
	}
	if len(ix.hostKeys) != 1 || hk.recorded != 1 {
		t.Fatalf("re-key prompted or recorded again: %d prompts, %d records", len(ix.hostKeys), hk.recorded)
	}
}
func TestRekeyRefusesAnotherKey(t *testing.T) {
	first := clientKey(t).PublicKey()
	check := pinnedHostKey(func(ssh.PublicKey) error { return nil })
	if err := check(first); err != nil {
		t.Fatal(err)
	}
	if err := check(first); err != nil {
		t.Fatalf("same key at re-key: %v", err)
	}
	if err := check(clientKey(t).PublicKey()); fault.CodeOf(err) != fault.HostKeyChanged {
		t.Fatalf("another key at re-key: %v", err)
	}
}

// Remote-supplied text stays in the cause: Error() may contain it, the
// message a client sees (fault.Status) never does.
func TestRemoteTextNeverReachesTheMessage(t *testing.T) {
	const marker = "REMOTE-SUPPLIED-TEXT"
	calls := 0
	inner := startServer(t, passwordServer("u", "pw", &calls))
	cfg := passwordServer("u", "pw", &calls)
	cfg.BannerCallback = func(ssh.ConnMetadata) string { return marker }
	jump := startServer(t, cfg)
	d, _ := newDialer(trusting(jump, inner), nil)
	tgt := Target{Owner: 1, Jumps: []Hop{{Host: jump.host, Port: jump.port, User: "u", Auth: Auth{Password: "pw"}}},
		Hop: Hop{Host: inner.host, Port: 1, User: "u", Auth: Auth{Password: "pw"}}}
	var errs []error
	_, err := d.Dial(t.Context(), tgt, &prompts{banner: true})
	errs = append(errs, err)
	_, err = d.Dial(t.Context(), tgt, &prompts{banner: false})
	errs = append(errs, err)
	for _, err := range errs {
		if err == nil {
			t.Fatal("dial succeeded")
		}
		status, code, message := fault.Status(err)
		if strings.Contains(message, marker) || code == fault.Internal || status == 0 {
			t.Errorf("%d %s %q", status, code, message)
		}
	}
	if he, _ := errors.AsType[*HopError](errs[0]); he == nil || he.Role != RoleTarget || !strings.Contains(errs[0].Error(), marker) {
		t.Fatalf("the cause is kept for logs: %v", errs[0])
	}
}

// Connected sees each connection Dial returns, and nothing of a failed
// attempt.
func TestConnectedSeesEachConnection(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	d, _ := newDialer(trusting(s), nil)
	var seen []*Conn
	d.Connected = func(tg Target, c *Conn) {
		if tg.Hop.User != "u" {
			t.Errorf("target %+v", tg.Hop)
		}
		seen = append(seen, c)
	}
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "wrong"}), nil); err == nil {
		t.Fatal("wrong password accepted")
	}
	if len(seen) != 1 || seen[0] != c || c.KeyExchange() == "" {
		t.Fatalf("Connected saw %d connections", len(seen))
	}
}
