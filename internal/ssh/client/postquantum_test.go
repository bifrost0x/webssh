package client

import (
	"bytes"
	"io"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
)

var classicalOnly = []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256}

// With the requirement only the hybrid exchange is offered; the legacy
// setting keeps its ciphers, MACs and host key but adds no key exchange.
func TestRequiredPostQuantumOffersOnlyHybrid(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		a := hopAlgorithms(legacy, true)
		if !slices.Equal(a.KeyExchanges, []string{ssh.KeyExchangeMLKEM768X25519}) {
			t.Errorf("legacy=%v: key exchanges %v", legacy, a.KeyExchanges)
		}
		plain := Algorithms(legacy)
		if !slices.Equal(a.Ciphers, plain.Ciphers) || !slices.Equal(a.MACs, plain.MACs) || !slices.Equal(a.HostKeys, plain.HostKeys) {
			t.Errorf("legacy=%v: requirement changed more than the key exchange", legacy)
		}
	}
	if !slices.Equal(hopAlgorithms(true, false).KeyExchanges, Algorithms(true).KeyExchanges) {
		t.Error("without the requirement the lists differ from Algorithms")
	}
}

func postQuantumServer(t *testing.T, kex []string, version string) *testServer {
	t.Helper()
	calls := 0
	cfg := passwordServer("u", "pw", &calls)
	cfg.KeyExchanges = kex
	cfg.ServerVersion = version
	return startServer(t, cfg)
}

func TestRequirePostQuantumDial(t *testing.T) {
	t.Run("hybrid server", func(t *testing.T) {
		s := postQuantumServer(t, nil, "")
		d, _ := newDialer(trusting(s), nil)
		tgt := target(s, "u", Auth{Password: "pw"})
		tgt.RequirePostQuantum = true
		c, err := d.Dial(t.Context(), tgt, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if !c.PostQuantum() {
			t.Fatalf("negotiated %v", c.KeyExchanges())
		}
	})
	t.Run("classical server", func(t *testing.T) {
		s := postQuantumServer(t, classicalOnly, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
		d, _ := newDialer(trusting(s), nil)
		tgt := target(s, "u", Auth{Password: "pw"})
		tgt.RequirePostQuantum = true
		_, err := d.Dial(t.Context(), tgt, nil)
		role, code := hopOf(t, err)
		if role != RoleTarget || code != fault.PostQuantumUnavailable {
			t.Fatalf("got %s %s: %v", role, code, err)
		}
		fe, _ := fault.From(err)
		if fe.Details["hop"] != "target" || fe.Details["server_version"] != "OpenSSH_9.6p1" {
			t.Fatalf("details %v", fe.Details)
		}
		_, _, message := fault.Status(err)
		if message != fault.PostQuantumUnavailable.DefaultMessage() {
			t.Fatalf("message %q", message)
		}
	})
	t.Run("classical server without the requirement", func(t *testing.T) {
		s := postQuantumServer(t, classicalOnly, "")
		d, _ := newDialer(trusting(s), nil)
		c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	})
	t.Run("classical jump host", func(t *testing.T) {
		calls := 0
		inner := startServer(t, passwordServer("in", "pw", &calls))
		jump := postQuantumServer(t, classicalOnly, "SSH-2.0-OpenSSH_9.2p1")
		d, _ := newDialer(trusting(jump, inner), nil)
		_, err := d.Dial(t.Context(), Target{Owner: 1, RequirePostQuantum: true,
			Jumps: []Hop{{Host: jump.host, Port: jump.port, User: "u", Auth: Auth{Password: "pw"}}},
			Hop:   Hop{Host: inner.host, Port: inner.port, User: "in", Auth: Auth{Password: "pw"}},
		}, nil)
		role, code := hopOf(t, err)
		fe, _ := fault.From(err)
		if role != RoleJump || code != fault.PostQuantumUnavailable || fe.Details["hop"] != "jump_host" ||
			fe.Details["server_version"] != "OpenSSH_9.2p1" || calls != 0 {
			t.Fatalf("got %s %s %v, target saw %d attempts", role, code, fe.Details, calls)
		}
	})
	// The legacy setting reaches a server with only SHA-1 key exchange;
	// with the requirement it must not.
	t.Run("legacy with the requirement", func(t *testing.T) {
		s := postQuantumServer(t, []string{ssh.InsecureKeyExchangeDH14SHA1}, "")
		d, _ := newDialer(trusting(s), nil)
		tgt := target(s, "u", Auth{Password: "pw"})
		tgt.Hop.Legacy = true
		c, err := d.Dial(t.Context(), tgt, nil)
		if err != nil {
			t.Fatalf("legacy alone: %v", err)
		}
		_ = c.Close()
		tgt.RequirePostQuantum = true
		if _, err := d.Dial(t.Context(), tgt, nil); fault.CodeOf(err) != fault.PostQuantumUnavailable {
			t.Fatalf("legacy with the requirement: %v", err)
		}
	})
	// A failure other than the key exchange keeps its own code.
	t.Run("other failure", func(t *testing.T) {
		s := postQuantumServer(t, nil, "")
		d, _ := newDialer(trusting(s), nil)
		tgt := target(s, "u", Auth{Password: "wrong"})
		tgt.RequirePostQuantum = true
		if _, err := d.Dial(t.Context(), tgt, nil); fault.CodeOf(err) != fault.AuthFailed {
			t.Fatalf("got %v", err)
		}
	})
}

// fakeConn serves fixed bytes in small reads.
type fakeConn struct {
	net.Conn
	r io.Reader
}

func (f fakeConn) Read(p []byte) (int, error) { return f.r.Read(p[:min(len(p), 3)]) }

func TestVersionConnSoftwareVersion(t *testing.T) {
	for in, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.9\r\n":                       "OpenSSH_9.9",
		"banner line\r\nSSH-2.0-dropbear_2022.83\r\nxx": "dropbear_2022.83",
		"SSH-2.0-Cisco-1.25\n":                          "Cisco-1.25",
		"SSH-2.0-OpenSSH_9.6p1 <script>\r\n":            "OpenSSH_9.6p1",
		"SSH-2.0-<b>evil</b>\r\n":                       "",
		"SSH-2.0-OpenSSH_9.9":                           "",
		"no version at all\r\n":                         "",
	} {
		c := &versionConn{Conn: fakeConn{r: bytes.NewReader([]byte(in))}}
		_, _ = io.ReadAll(c)
		if got := c.softwareVersion(); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	// Recording stops after the limit.
	long := bytes.Repeat([]byte("x\n"), maxVersionPreface)
	c := &versionConn{Conn: fakeConn{r: io.MultiReader(bytes.NewReader(long), bytes.NewReader([]byte("SSH-2.0-late\n")))}}
	_, _ = io.ReadAll(c)
	if got := c.softwareVersion(); got != "" {
		t.Fatalf("recorded %q past the limit", got)
	}
}
