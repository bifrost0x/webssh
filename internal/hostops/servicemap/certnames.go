package servicemap

import (
	"context"
	"crypto/x509"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Limits for the blocks whose domains come from their certificate alone.
const (
	maxNamed    = 8
	maxSANs     = 20
	webPort     = 443
	nameTimeout = 3 * time.Second
)

// askUnread asks what answers on the port for HTTPS for its certificate
// when no entry of a web server is known for it. This works for every
// program, also for one the map has never heard of. The listeners of jobs
// are left out: they are taken to be those of a web server that was read.
// The returned function waits for the answers and enters them.
func (m *Map) askUnread(ctx context.Context, dial Dial, jobs []certJob) (enter func()) {
	known := map[string]bool{}
	for _, r := range m.Routes {
		known[r.Proxy] = true
	}
	taken := map[netip.AddrPort]bool{}
	for _, j := range jobs {
		taken[j.addr] = true
	}
	// A server usually takes both families with two listeners.
	local4 := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), webPort)
	local6 := netip.AddrPortFrom(netip.IPv6Loopback(), webPort)
	type door struct {
		addr    netip.AddrPort
		address string // as it was reported
		leaf    *x509.Certificate
	}
	found := map[string]*door{}
	var order []string
	for _, p := range m.Ports {
		if p.Protocol != "tcp" || p.Port != webPort || p.Node == "" || known[p.Node] {
			continue
		}
		at, ok := dialable(p.Address)
		addr := netip.AddrPortFrom(at, webPort)
		if !ok || taken[addr] || everywhere(p.Address) && (taken[local4] || taken[local6]) {
			continue
		}
		if old := found[p.Node]; old != nil {
			if rank(at) > rank(old.addr.Addr()) {
				old.addr, old.address = addr, p.Address
			}
			continue
		}
		if len(order) < maxNamed {
			order = append(order, p.Node)
			found[p.Node] = &door{addr: addr, address: p.Address}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	var wg sync.WaitGroup
	for _, id := range order {
		d := found[id]
		wg.Go(func() { d.leaf = askLeaf(ctx, dial, d.addr) })
	}
	return func() {
		defer cancel()
		wg.Wait()
		for _, id := range order {
			if d := found[id]; d.leaf != nil {
				m.name(id, d.address, d.leaf)
			}
		}
		m.complete()
	}
}

func (m *Map) name(id, address string, leaf *x509.Certificate) {
	at := slices.IndexFunc(m.Nodes, func(n Node) bool { return n.ID == id })
	if m.Nodes[at].Kind == NodeUnknown {
		at = m.split(at, address)
	}
	n := &m.Nodes[at]
	n.Names, n.Cert = publicNames(leaf), describe(leaf)
	if n.Kind == NodeProgram || n.Name == "" {
		// It serves HTTPS on the port of web servers, so it is one.
		n.Kind = NodeWebServer
		m.Sources = append(m.Sources, Source{Kind: "HTTPS", Node: n.ID, Status: StatusUnsupported})
	}
}

func everywhere(address string) bool {
	return address == "*" || address == "0.0.0.0" || address == "::"
}

// split gives the listener that answered at address a block of its own.
// The block it came from stands for all programs that cannot be told apart.
func (m *Map) split(at int, address string) int {
	unknown := m.Nodes[at].ID
	n := Node{ID: unknown + ":" + itoa(webPort), Kind: NodeWebServer}
	left := false
	for i := range m.Ports {
		p := &m.Ports[i]
		if p.Node != unknown {
			continue
		}
		// One server usually takes both families with two listeners.
		if p.Protocol != "tcp" || p.Port != webPort || p.Address != address && (!everywhere(p.Address) || !everywhere(address)) {
			left = true
			continue
		}
		p.Node = n.ID
		n.Publish = append(n.Publish, Bind{Address: p.Address, HostPort: p.Port, Port: p.Port, Protocol: p.Protocol, Everyone: p.Scope == "all"})
	}
	if left {
		m.Nodes = append(m.Nodes, n)
		return len(m.Nodes) - 1
	}
	m.Nodes[at] = n
	return at
}

func askLeaf(ctx context.Context, dial Dial, addr netip.AddrPort) *x509.Certificate {
	raw, err := dial(ctx, addr)
	if err != nil {
		return nil
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	// An address is never sent as the name of the handshake: the server
	// answers with the certificate it has for requests without one.
	return presentedLeaf(ctx, raw, "127.0.0.1", nil)
}

// publicNames are the domains of a certificate. Names without a dot and
// the placeholder of Traefik lead nowhere.
func publicNames(leaf *x509.Certificate) []string {
	var out []string
	for _, name := range leaf.DNSNames {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if len(out) >= maxSANs || slices.Contains(out, name) || !strings.Contains(name, ".") || !validHost(strings.TrimPrefix(name, "*.")) ||
			strings.HasSuffix(name, ".traefik.default") || strings.HasSuffix(name, ".localdomain") {
			continue
		}
		out = append(out, name)
	}
	return out
}
