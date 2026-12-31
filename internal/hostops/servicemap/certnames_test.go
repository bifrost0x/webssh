package servicemap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func namedLeaf(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A program nobody has heard of shows its domains through its certificate.
func TestNamesOfUnreadServers(t *testing.T) {
	leaf := namedLeaf(t, "Cloud.Example.test", "cloud.example.test", "*.example.test", "snakeoil", "a.b.traefik.default")
	var asked []string
	dial := func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
		asked = append(asked, addr.String())
		a, b := net.Pipe()
		go func() {
			defer func() { _ = b.Close() }()
			_ = tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if h.ServerName != "" {
					t.Errorf("a name was sent: %q", h.ServerName)
				}
				return &leaf, nil
			}}).HandshakeContext(t.Context())
		}()
		return a, nil
	}
	port := func(number int, address, node string) Port {
		return Port{Protocol: "tcp", Address: address, Port: number, Node: node}
	}
	m := &Map{Nodes: []Node{{ID: "u:strange", Kind: NodeProgram, Name: "strange"}, {ID: "u:other", Kind: NodeProgram, Name: "other"}},
		Ports: []Port{port(443, "192.168.1.5", "u:strange"), port(443, "*", "u:strange"), port(8080, "*", "u:other")}}
	m.CheckCertificates(t.Context(), dial, time.Now())
	n := m.Nodes[0]
	if n.Kind != NodeWebServer || !slices.Equal(n.Names, []string{"cloud.example.test", "*.example.test"}) || n.Cert == nil {
		t.Errorf("%+v", n)
	}
	if !slices.Equal(asked, []string{"127.0.0.1:443"}) || m.Nodes[1].Kind != NodeProgram || len(m.Findings) != 0 || m.Complete {
		t.Errorf("asked %v, map %+v", asked, m)
	}

	// Out of the block for everything that is not visible, only this port.
	m = &Map{Nodes: []Node{{ID: "unknown", Kind: NodeUnknown}}, Ports: []Port{port(22, "*", "unknown"), port(443, "*", "unknown"), port(443, "::", "unknown"), port(443, "10.0.0.7", "unknown"), port(443, "127.0.0.2", "unknown")}}
	m.CheckCertificates(t.Context(), dial, time.Now())
	if n := m.Nodes[1]; len(m.Nodes) != 2 || n.Kind != NodeWebServer || len(n.Names) != 2 || len(n.Publish) != 2 || m.Nodes[0].Names != nil {
		t.Errorf("%+v", m.Nodes)
	}
	for i, want := range []string{"unknown", "unknown:443", "unknown:443", "unknown", "unknown"} {
		if m.Ports[i].Node != want {
			t.Errorf("port %+v, want %s", m.Ports[i], want)
		}
	}
	m = &Map{Nodes: []Node{{ID: "unknown", Kind: NodeUnknown}}, Ports: []Port{port(443, "*", "unknown")}}
	m.CheckCertificates(t.Context(), dial, time.Now())
	if len(m.Nodes) != 1 || m.Nodes[0].ID != "unknown:443" {
		t.Errorf("an empty block stayed: %+v", m.Nodes)
	}

	// Its entries were read: they say more than the certificate.
	m = &Map{Nodes: []Node{{ID: "w:nginx", Kind: NodeWebServer}}, Routes: []Route{{Proxy: "w:nginx", Domain: "a.test"}}, Ports: []Port{port(443, "*", "w:nginx")}}
	asked = nil
	m.CheckCertificates(t.Context(), dial, time.Now())
	if len(asked) != 0 || m.Nodes[0].Names != nil {
		t.Errorf("asked %v", asked)
	}

	// No TLS there, or no connection: the block stays what it was.
	m = &Map{Nodes: []Node{{ID: "u:x", Kind: NodeProgram}}, Ports: []Port{port(443, "*", "u:x")}, Sources: []Source{{Kind: "ports", Status: StatusOK}}}
	m.CheckCertificates(t.Context(), func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, net.ErrClosed }, time.Now())
	if m.Nodes[0].Kind != NodeProgram || !m.Complete {
		t.Errorf("%+v", m)
	}
}

// A program that accepts and stays silent must not use up the time for the
// certificates of the known domains.
func TestSilentServerLeavesTimeForDomains(t *testing.T) {
	leaf := namedLeaf(t, "a.test")
	synctest.Test(t, func(t *testing.T) {
		dial := func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer func() { _ = b.Close() }()
				if addr.Addr().String() == "10.0.0.7" {
					_, _ = io.Copy(io.Discard, b)
					return
				}
				time.Sleep(certTimeout - time.Second)
				_ = tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}}).HandshakeContext(t.Context())
			}()
			return a, nil
		}
		m := certMap("a.test")
		m.Ports[0].Node = "w:nginx"
		m.Nodes = append(m.Nodes, Node{ID: "u:silent", Kind: NodeProgram, Name: "silent"})
		m.Ports = append(m.Ports, Port{Protocol: "tcp", Address: "10.0.0.7", Port: 443, Node: "u:silent"})
		start := time.Now()
		m.CheckCertificates(t.Context(), dial, start)
		if took := time.Since(start); took > certTimeout {
			t.Errorf("took %s", took)
		}
		if c := m.Routes[0].Cert; c == nil || c.Status != "ok" || m.Nodes[1].Kind != NodeProgram {
			t.Errorf("cert %+v, node %+v", c, m.Nodes[1])
		}
	})
}

// Who holds port 443 is often not certain. The domains of a web server that
// was read are checked all the same, but not at a service that is another.
func TestCertificatesOfUncertainListeners(t *testing.T) {
	leaf := namedLeaf(t, "d.test")
	for name, tc := range map[string]struct {
		nodes []Node
		ports []Port
		want  string
	}{
		"not visible":       {[]Node{{ID: "unknown", Kind: NodeUnknown}}, []Port{{Address: "*", Node: "unknown"}}, "127.0.0.1:443"},
		"unlinked unit":     {[]Node{{ID: "u:web", Kind: NodeProgram, Name: "web"}}, []Port{{Address: "*", Node: "u:web"}}, "127.0.0.1:443"},
		"assumed":           {[]Node{{ID: "w:cloudflared", Kind: NodeWebServer, Proxy: "cloudflared"}}, []Port{{Address: "*", Node: "w:cloudflared", Assumed: true}}, "127.0.0.1:443"},
		"both families":     {[]Node{{ID: "unknown", Kind: NodeUnknown}}, []Port{{Address: "0.0.0.0", Node: "unknown"}, {Address: "::", Node: "unknown"}}, "127.0.0.1:443"},
		"two programs":      {[]Node{{ID: "u:web", Kind: NodeProgram, Name: "web"}}, []Port{{Address: "*", Node: "u:web", service: []string{"php", "nginx"}}}, "127.0.0.1:443"},
		"another service":   {[]Node{{ID: "u:cockpit", Kind: NodeProgram, Name: "cockpit"}}, []Port{{Address: "127.0.0.1", Node: "u:cockpit", service: []string{"cockpit-tls"}}, {Address: "203.0.113.5", Node: "w:nginx"}}, "203.0.113.5:443"},
		"own before others": {[]Node{{ID: "unknown", Kind: NodeUnknown}}, []Port{{Address: "127.0.0.1", Node: "unknown"}, {Address: "203.0.113.5", Node: "w:nginx"}}, "203.0.113.5:443"},
	} {
		m := certMap("d.test")
		m.Nodes[0].Proxy = "nginx" // as every web server that is read has it
		m.Nodes, m.Ports = append(m.Nodes, tc.nodes...), tc.ports
		for i := range m.Ports {
			m.Ports[i].Protocol, m.Ports[i].Port = "tcp", 443
		}
		m.CheckCertificates(t.Context(), func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			if addr.String() != tc.want {
				if name == "both families" {
					t.Errorf("%s: the second listener of the same server was asked at %s", name, addr)
				}
				return nil, net.ErrClosed
			}
			a, b := net.Pipe()
			go func() {
				defer func() { _ = b.Close() }()
				_ = tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}}).HandshakeContext(t.Context())
			}()
			return a, nil
		}, time.Now())
		if c := m.Routes[0].Cert; c == nil || c.Status != "ok" || !c.Matches {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// Thousands of entries, ports and blocks at once stay cheap: none of them
// is compared with all the others.
func TestManyListenersStayCheap(t *testing.T) {
	m := &Map{Nodes: []Node{{ID: "w:nginx", Kind: NodeWebServer, Proxy: "nginx"}}}
	for i := range 4000 {
		at := itoa(i)
		m.Nodes = append(m.Nodes, Node{ID: "r:" + at, Kind: NodeProgram})
		m.Ports = append(m.Ports, Port{Protocol: "tcp", Address: "10.1." + itoa(i/250) + "." + itoa(i%250), Port: 443, Node: "r:" + at})
		m.Routes = append(m.Routes, Route{ID: at, Proxy: "w:nginx", Domain: "d" + at + ".test", TLS: true, tlsPort: 443})
	}
	start := time.Now()
	if jobs, left := m.certJobs(); len(jobs) != 4000 || left != 0 {
		t.Errorf("%d jobs, %d left", len(jobs), left)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %s", took)
	}
}
