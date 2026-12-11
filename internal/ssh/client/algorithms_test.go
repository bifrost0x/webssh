package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/netpolicy"
)

func TestAlgorithmsExcludeLegacyByDefault(t *testing.T) {
	never := []string{ssh.InsecureKeyExchangeDH1SHA1, "ssh-dss", "aes192-cbc", "aes256-cbc", "hmac-md5", "hmac-md5-96", ssh.InsecureHMACSHA196, "arcfour", "arcfour128", "arcfour256"}
	legacyOnly := []string{ssh.KeyAlgoRSA, ssh.InsecureKeyExchangeDH14SHA1, ssh.InsecureKeyExchangeDHGEXSHA1, ssh.InsecureCipherAES128CBC, ssh.InsecureCipherTripleDESCBC}
	plain, legacy := Algorithms(false), Algorithms(true)
	all := func(a ssh.Algorithms) []string {
		return slices.Concat(a.KeyExchanges, a.Ciphers, a.MACs, a.HostKeys)
	}
	for _, bad := range slices.Concat(never, legacyOnly) {
		if slices.Contains(all(plain), bad) {
			t.Errorf("%s offered without the legacy setting", bad)
		}
	}
	for _, bad := range never {
		if slices.Contains(all(legacy), bad) {
			t.Errorf("%s offered with the legacy setting", bad)
		}
	}
	// Legacy algorithms come last, after every modern one.
	for _, pair := range [][2][]string{
		{plain.KeyExchanges, legacy.KeyExchanges}, {plain.Ciphers, legacy.Ciphers}, {plain.HostKeys, legacy.HostKeys},
	} {
		if !slices.Equal(pair[0], pair[1][:len(pair[0])]) || len(pair[1]) <= len(pair[0]) {
			t.Errorf("legacy list %v does not extend %v at the end", pair[1], pair[0])
		}
	}
	for _, a := range plain.HostKeys {
		if a == ssh.KeyAlgoRSA || bytes.Contains([]byte(a), []byte("cert")) || (bytes.Contains([]byte(a), []byte("mldsa")) && a != ssh.KeyAlgoMLDSA44Ed25519) {
			t.Errorf("host key algorithm %s offered", a)
		}
	}
	// The composite algorithm of OpenSSH 10.6 comes after every classical
	// one, as in OpenSSH, and before the legacy additions.
	if i := slices.Index(plain.HostKeys, ssh.KeyAlgoMLDSA44Ed25519); i != len(plain.HostKeys)-1 {
		t.Errorf("%s at %d of %v", ssh.KeyAlgoMLDSA44Ed25519, i, plain.HostKeys)
	}
}

func rsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An RSA key never signs with SHA-1 without the legacy setting, even
// when the server accepts nothing else; with the setting it does.
func TestRSAKeyNeverSignsSHA1WithoutLegacy(t *testing.T) {
	key := rsaSigner(t)
	accepted := 0
	s := startServer(t, &ssh.ServerConfig{
		PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoRSA},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(k.Marshal(), key.PublicKey().Marshal()) {
				return nil, errors.New("unknown key")
			}
			accepted++
			return nil, nil
		},
	})
	d, _ := newDialer(trusting(s), keyMap{"rsa": key})
	tgt := target(s, "u", Auth{KeyID: "rsa"})
	if _, err := d.Dial(t.Context(), tgt, nil); fault.CodeOf(err) != fault.AuthFailed || accepted != 0 {
		t.Fatalf("without legacy: %v, %d signatures accepted", err, accepted)
	}
	tgt.Hop.Legacy = true
	c, err := d.Dial(t.Context(), tgt, nil)
	if err != nil {
		t.Fatalf("with legacy: %v", err)
	}
	_ = c.Close()

	restricted, err := restrictSigner(key, false)
	if err != nil {
		t.Fatal(err)
	}
	if algos := restricted.(ssh.MultiAlgorithmSigner).Algorithms(); slices.Contains(algos, ssh.KeyAlgoRSA) {
		t.Fatalf("restricted signer allows %v", algos)
	}
}

// plainSigner hides the AlgorithmSigner methods of a key.
type plainSigner struct{ s ssh.Signer }

func (p plainSigner) PublicKey() ssh.PublicKey { return p.s.PublicKey() }
func (p plainSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return p.s.Sign(r, data)
}

// restrictSigner fails closed: an RSA signer that cannot be restricted is
// not used at all.
func TestRestrictSignerFailsClosed(t *testing.T) {
	key := plainSigner{rsaSigner(t)}
	for _, legacy := range []bool{false, true} {
		if _, err := restrictSigner(key, legacy); !errors.Is(err, errSignerAlgorithms) {
			t.Fatalf("legacy=%v: %v", legacy, err)
		}
	}
	if _, err := sha1Signer(key); !errors.Is(err, errSignerAlgorithms) {
		t.Fatal(err)
	}
	called := 0
	s := startServer(t, &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		called++
		return nil, nil
	}})
	d, _ := newDialer(trusting(s), keyMap{"rsa": key})
	if _, err := d.Dial(t.Context(), target(s, "u", Auth{KeyID: "rsa"}), nil); err == nil || called != 0 {
		t.Fatalf("got %v, server saw %d attempts", err, called)
	}
	// Non-RSA keys are used as they are.
	ed := clientKey(t)
	if got, err := restrictSigner(ed, false); err != nil || got != ed {
		t.Fatalf("ed25519: %v", err)
	}
}

// The dialer goes through the real network policy: BLOCK_INTERNAL_SSH
// refuses the target before any packet, and on a tailnet node a relay on
// loopback is refused while a loopback target is not.
func TestDialerUsesNetworkPolicy(t *testing.T) {
	calls := 0
	s := startServer(t, passwordServer("u", "pw", &calls))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	blocked, err := netpolicy.New(netpolicy.Config{BlockInternal: true, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	d := &Dialer{Net: blocked, HostKeys: trusting(s), Keepalive: -1}
	_, err = d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if role, code := hopOf(t, err); role != RoleTarget || code != fault.TargetBlocked || calls != 0 {
		t.Fatalf("blocked target: %s %s, %d attempts", role, code, calls)
	}

	node, err := netpolicy.New(netpolicy.Config{Logger: quiet, Tailnet: netpolicy.Tailnet{
		Interface: "tailscale0", InterfacePresent: func(string) bool { return true },
		Lookup: func(_ context.Context, addr netip.Addr) (netpolicy.Route, error) {
			if addr.IsLoopback() {
				return netpolicy.Route{Interface: "lo", Local: true}, nil
			}
			return netpolicy.Route{Interface: "eth0"}, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d = &Dialer{Net: node, HostKeys: trusting(s), Keepalive: -1, HandshakeTimeout: 300 * time.Millisecond}
	c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
	if err != nil {
		t.Fatalf("loopback target on a tailnet node: %v", err)
	}
	_ = c.Close()
	viaJump := target(s, "u", Auth{Password: "pw"})
	viaJump.Jumps = []Hop{{Host: s.host, Port: s.port, User: "u", Auth: Auth{Password: "pw"}}}
	_, err = d.Dial(t.Context(), viaJump, nil)
	if role, _ := hopOf(t, err); role != RoleJump || !errors.Is(err, netpolicy.ErrTailnetRestricted) {
		t.Fatalf("loopback jump host on a tailnet node: %v", err)
	}
	// A second jump host on loopback is a relay too.
	viaTwo := target(s, "u", Auth{Password: "pw"})
	viaTwo.Jumps = []Hop{
		{Host: "192.0.2.1", Port: 22, User: "u", Auth: Auth{Password: "pw"}},
		{Host: "127.0.0.1", Port: s.port, User: "u", Auth: Auth{Password: "pw"}},
	}
	_, err = d.Dial(t.Context(), viaTwo, nil)
	if role, _ := hopOf(t, err); role != RoleJump || !errors.Is(err, netpolicy.ErrTailnetRestricted) {
		t.Fatalf("loopback second jump host on a tailnet node: %v", err)
	}
	viaSOCKS := target(s, "u", Auth{Password: "pw"})
	viaSOCKS.Proxy = &SOCKS{Host: "127.0.0.1", Port: 1080}
	_, err = d.Dial(t.Context(), viaSOCKS, nil)
	if role, _ := hopOf(t, err); role != RoleSOCKS || !errors.Is(err, netpolicy.ErrTailnetRestricted) {
		t.Fatalf("loopback SOCKS5 proxy on a tailnet node: %v", err)
	}
	behind := target(s, "u", Auth{Password: "pw"})
	behind.Hop.Host = "box.tail1234.ts.net"
	behind.Proxy = &SOCKS{Host: "192.0.2.1", Port: 1080, RemoteDNS: true}
	_, err = d.Dial(t.Context(), behind, nil)
	if role, _ := hopOf(t, err); role != RoleTarget || !errors.Is(err, netpolicy.ErrTailnetRestricted) {
		t.Fatalf("MagicDNS name behind SOCKS5: %v", err)
	}
}

// hmac-sha1 is a legacy algorithm too.
func TestHMACSHA1OnlyWithLegacy(t *testing.T) {
	if slices.Contains(Algorithms(false).MACs, ssh.HMACSHA1) {
		t.Fatal("hmac-sha1 offered without the legacy setting")
	}
	if l := Algorithms(true).MACs; l[len(l)-1] != ssh.HMACSHA1 {
		t.Fatalf("hmac-sha1 not last with the legacy setting: %v", l)
	}
}

// An RSA certificate is restricted like a plain RSA key.
func TestRestrictSignerRSACertificate(t *testing.T) {
	key := rsaSigner(t)
	ca := clientKey(t)
	cert := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"u"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := restrictSigner(cs, false)
	if err != nil {
		t.Fatalf("certificate signer: %v", err)
	}
	mas, ok := restricted.(ssh.MultiAlgorithmSigner)
	if !ok || slices.Contains(mas.Algorithms(), ssh.KeyAlgoRSA) || slices.Contains(mas.Algorithms(), ssh.CertAlgoRSAv01) {
		t.Fatalf("certificate may sign with SHA-1: %T", restricted)
	}
	if _, err := restrictSigner(plainSigner{cs}, false); err == nil {
		t.Fatal("unrestrictable certificate signer accepted")
	}
}

// The hybrid post-quantum key exchange is offered first, with and without
// the legacy setting, so every server that supports it negotiates it.
func TestPostQuantumKeyExchangeOfferedFirst(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		if kex := Algorithms(legacy).KeyExchanges; len(kex) == 0 || kex[0] != ssh.KeyExchangeMLKEM768X25519 {
			t.Errorf("legacy=%v: key exchanges %v", legacy, kex)
		}
	}
	if !PostQuantum(ssh.KeyExchangeMLKEM768X25519) || PostQuantum(ssh.KeyExchangeCurve25519) || PostQuantum("") {
		t.Fatal("PostQuantum misclassifies key exchanges")
	}
}

// KeyExchange reports what the target negotiated: the hybrid method with a
// server that offers it, the classical one with a server that does not.
func TestConnReportsNegotiatedKeyExchange(t *testing.T) {
	for name, tc := range map[string]struct {
		server []string
		want   string
	}{
		"post-quantum": {nil, ssh.KeyExchangeMLKEM768X25519},
		"classical":    {[]string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256}, ssh.KeyExchangeCurve25519},
	} {
		t.Run(name, func(t *testing.T) {
			var calls int
			cfg := passwordServer("u", "pw", &calls)
			cfg.KeyExchanges = tc.server
			s := startServer(t, cfg)
			d, _ := newDialer(trusting(s), nil)
			c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if got := c.KeyExchange(); got != tc.want {
				t.Fatalf("KeyExchange() = %q, want %q", got, tc.want)
			}
		})
	}
}

// A classical jump host makes the connection classical even when the target
// negotiates the hybrid exchange: the login to the jump host is protected
// only by the jump host's own exchange.
func TestJumpHostKeyExchangeCountsForPostQuantum(t *testing.T) {
	for name, tc := range map[string]struct {
		jump []string
		want bool
	}{
		"hybrid jump":    {nil, true},
		"classical jump": {[]string{ssh.KeyExchangeCurve25519}, false},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			inner := startServer(t, passwordServer("in", "pw", &calls))
			jcfg := passwordServer("jump", "pw", &calls)
			jcfg.KeyExchanges = tc.jump
			jump := startServer(t, jcfg)
			d, _ := newDialer(trusting(jump, inner), nil)
			c, err := d.Dial(t.Context(), Target{Owner: 1,
				Jumps: []Hop{{Host: jump.host, Port: jump.port, User: "jump", Auth: Auth{Password: "pw"}}},
				Hop:   Hop{Host: inner.host, Port: inner.port, User: "in", Auth: Auth{Password: "pw"}},
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if got := c.KeyExchanges(); len(got) != 2 || got[1] != ssh.KeyExchangeMLKEM768X25519 {
				t.Fatalf("KeyExchanges() = %v", got)
			}
			if c.KeyExchange() != ssh.KeyExchangeMLKEM768X25519 || c.PostQuantum() != tc.want {
				t.Fatalf("KeyExchange() = %q, PostQuantum() = %v, want %v", c.KeyExchange(), c.PostQuantum(), tc.want)
			}
		})
	}
}
