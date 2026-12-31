package servicemap

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
)

// doors finds the listeners of web servers. It is built once for a map: a
// host can report thousands of entries, ports and blocks at the same time.
type doors struct {
	nodes map[string]*Node
	ports map[int][]*Port // TCP listeners by number
	known map[doorKey]netip.AddrPort
}

type doorKey struct {
	proxy string
	port  int
}

func (m *Map) doors() *doors {
	d := &doors{nodes: map[string]*Node{}, ports: map[int][]*Port{}, known: map[doorKey]netip.AddrPort{}}
	for i := range m.Nodes {
		d.nodes[m.Nodes[i].ID] = &m.Nodes[i]
	}
	for i := range m.Ports {
		if p := &m.Ports[i]; p.Protocol == "tcp" {
			d.ports[p.Port] = append(d.ports[p.Port], p)
		}
	}
	return d
}

// of finds the address of the host at which the web server of r takes TLS
// connections.
func (d *doors) of(r Route) (netip.AddrPort, bool) {
	key := doorKey{r.Proxy, r.tlsPort}
	addr, ok := d.known[key]
	if !ok {
		addr = d.find(key)
		d.known[key] = addr
	}
	return addr, addr.IsValid()
}

func (d *doors) find(key doorKey) netip.AddrPort {
	n := d.nodes[key.proxy]
	if n == nil {
		return netip.AddrPort{}
	}
	program := n.Proxy
	if program == "npm" {
		program = "nginx"
	}
	if n.NetOf != "" {
		// Its ports are those of the container whose network it uses.
		if n = d.nodes[n.NetOf]; n == nil {
			return netip.AddrPort{}
		}
	}
	port, published := key.port, n.Kind == NodeContainer && !n.onHost
	if published {
		b := slices.IndexFunc(n.Publish, func(b Bind) bool { return b.Port == key.port && b.Protocol == "tcp" })
		if b < 0 {
			return netip.AddrPort{}
		}
		port = n.Publish[b].HostPort
	}
	if port < 1 || port > math.MaxUint16 {
		return netip.AddrPort{}
	}
	number := uint16(port) // #nosec G115 -- bounded above
	var best netip.Addr
	sure := false // best is a listener known to be its own
	for _, p := range d.ports[port] {
		own := p.Node == n.ID
		// Another web server may listen on the same number.
		if !own && (published || d.foreign(p, program)) || p.process != "" && p.process != program {
			continue
		}
		addr, ok := dialable(p.Address)
		if !ok || sure && !own {
			continue
		}
		if !best.IsValid() || own && !sure || rank(addr) > rank(best) {
			best, sure = addr, own
		}
	}
	if !best.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(best, number)
}

// rank prefers the addresses of the host that are always there.
func rank(a netip.Addr) int {
	switch {
	case a == netip.AddrFrom4([4]byte{127, 0, 0, 1}):
		return 2
	case a.IsLoopback():
		return 1
	}
	return 0
}

// foreign reports whether a listener belongs to a container, to another
// web server or to a service that does not run program.
func (d *doors) foreign(p *Port, program string) bool {
	if n := d.nodes[p.Node]; n != nil && !p.Assumed && (n.Kind == NodeContainer || n.Kind == NodeWebServer) {
		return true
	}
	return len(p.service) > 0 && len(p.service) < maxServicePrograms && !slices.Contains(p.service, program)
}

// dialable is the address of the host at which a listener answers.
func dialable(address string) (netip.Addr, bool) {
	if address == "*" {
		address = ""
	}
	addr, err := netip.ParseAddr(cmp.Or(address, "0.0.0.0"))
	if err != nil {
		return addr, false
	}
	switch {
	case !addr.IsUnspecified():
	case addr.Is4():
		addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	default:
		addr = netip.IPv6Loopback()
	}
	return addr, true
}
