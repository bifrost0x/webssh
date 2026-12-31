package servicemap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

func leafFor(t *testing.T, name string, until time.Time) tls.Certificate {
	t.Helper()
	return leafLasting(t, name, until, 90*24*time.Hour)
}

func leafLasting(t *testing.T, name string, until time.Time, lifetime time.Duration) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"Lab CA"}}, DNSNames: []string{name}, NotBefore: until.Add(-lifetime), NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func certMap(domains ...string) *Map {
	m := &Map{Nodes: []Node{{ID: "w:nginx", Kind: NodeWebServer}}, Ports: []Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 443}}}
	for i, d := range domains {
		m.Routes = append(m.Routes, Route{ID: "d" + itoa(i), Proxy: "w:nginx", Domain: d, TLS: true, tlsPort: 443})
	}
	return m
}

func TestCertificates(t *testing.T) {
	now := time.Now()
	certs := map[string]tls.Certificate{"ok.test": leafFor(t, "ok.test", now.Add(90*24*time.Hour)), "soon.test": leafFor(t, "soon.test", now.Add(9*24*time.Hour+time.Hour)),
		"old.test": leafFor(t, "old.test", now.Add(-time.Hour)), "wrong.test": leafFor(t, "other.test", now.Add(90*24*time.Hour)),
		"brief.test": leafLasting(t, "brief.test", now.Add(5*time.Hour), 12*time.Hour), "late.test": leafLasting(t, "late.test", now.Add(time.Hour), 12*time.Hour)}
	dial := func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
		if addr.String() != "127.0.0.1:443" {
			t.Errorf("dialled %s", addr)
		}
		a, b := net.Pipe()
		go func() {
			defer func() { _ = b.Close() }()
			_ = tls.Server(b, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				c, ok := certs[h.ServerName]
				if !ok {
					return nil, net.ErrClosed
				}
				return &c, nil
			}}).HandshakeContext(t.Context())
		}()
		return a, nil
	}
	m := certMap("ok.test", "soon.test", "old.test", "wrong.test", "broken.test", "*.wild.test", "", "ok.test", "brief.test", "late.test")
	m.CheckCertificates(t.Context(), dial, now)
	got := map[string]string{}
	for _, f := range m.Findings {
		got[f.Route] = f.Code + itoa(f.Days)
	}
	if len(got) != 4 || got["d9"] != "cert_expires0" || got["d1"] != "cert_expires9" || got["d2"] != "cert_expired0" || got["d3"] != "cert_mismatch0" {
		t.Errorf("findings %v", got)
	}
	if m.Findings[0].Code != "cert_expired" {
		t.Error("order of the findings")
	}
	if c := m.Routes[4].Cert; c == nil || c.Status != "unchecked" || m.Routes[5].Cert != nil || m.Routes[7].Cert == nil || m.Routes[0].Cert.Issuer != "Lab CA" {
		t.Errorf("routes %+v", m.Routes)
	}
	if s := m.Sources[0]; s.Status != StatusPartial || s.Notes[0].Code != "cert_failed" || m.Complete {
		t.Errorf("source %+v", s)
	}
}

func TestCertificatesWithoutForwarding(t *testing.T) {
	m := certMap("a.test", "b.test")
	m.CheckCertificates(t.Context(), func(context.Context, netip.AddrPort) (net.Conn, error) {
		return nil, fault.New(fault.JumpForwardingRefused, "")
	}, time.Now())
	if m.Sources[0].Status != StatusDenied || len(m.Findings) != 0 {
		t.Errorf("%+v", m)
	}
	// Without a listener that was found nothing is contacted.
	m = certMap("a.test")
	m.Ports = nil
	m.CheckCertificates(t.Context(), nil, time.Now())
	if s := m.Sources[0]; s.Status != StatusPartial || s.Notes[0].Code != "cert_no_listener" {
		t.Errorf("%+v", s)
	}
}

func TestListenerOfAContainer(t *testing.T) {
	m := &Map{Nodes: []Node{{ID: "c:1", Kind: NodeContainer, Publish: []Bind{{HostPort: 8443, Port: 443, Protocol: "tcp"}}}},
		Ports: []Port{{Protocol: "tcp", Address: "192.168.1.5", Port: 8443, Node: "c:1"}, {Protocol: "tcp", Address: "::", Port: 8443, Node: "c:1"}, {Protocol: "tcp", Address: "0.0.0.0", Port: 443}}}
	if a, ok := m.doors().of(Route{Proxy: "c:1", tlsPort: 443}); !ok || a.String() != "[::1]:8443" {
		t.Errorf("%v %v", a, ok)
	}
	if _, ok := m.doors().of(Route{Proxy: "c:1", tlsPort: 444}); ok {
		t.Error("unpublished port")
	}
}

// The certificate is read whether or not its issuer is trusted, and also
// from a server that then refuses the connection.
func TestPresentedLeaf(t *testing.T) {
	cert := leafFor(t, "a.test", time.Now().Add(24*time.Hour))
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(parsed)
	for name, c := range map[string]struct {
		roots *x509.CertPool
		auth  tls.ClientAuthType
		max   uint16
	}{
		"trusted": {trusted, tls.NoClientCert, tls.VersionTLS13}, "unknown issuer": {x509.NewCertPool(), tls.NoClientCert, tls.VersionTLS13},
		"client certificate, 1.3": {trusted, tls.RequireAnyClientCert, tls.VersionTLS13}, "client certificate, 1.2": {trusted, tls.RequireAnyClientCert, tls.VersionTLS12},
	} {
		near, far := net.Pipe()
		go func() {
			_ = tls.Server(far, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: c.auth, MinVersion: tls.VersionTLS12, MaxVersion: c.max}).HandshakeContext(t.Context())
			_ = far.Close()
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if leaf := presentedLeaf(ctx, near, "a.test", c.roots); leaf == nil || !leaf.Equal(parsed) {
			t.Errorf("%s: %v", name, leaf)
		}
		cancel()
		_ = near.Close()
	}
}
