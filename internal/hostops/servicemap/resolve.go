package servicemap

import (
	"context"
	"net/netip"
	"slices"
	"strings"
)

// hostNet names the network namespace of the host.
const hostNet = "host"

// world is everything the targets are looked up in.
type world struct {
	engine    engineFacts
	listeners []listener
	portsRead bool
	addresses []address
	addrRead  bool
	hosts     map[string]netip.Addr

	space              map[string]string       // network namespace by container ID
	members            map[string][]*container // running containers by namespace
	forwards, declares map[int][]hostPort      // TCP ports of the host by number
	nodes              map[string]Node
	order              []string
	listening          map[int][]listener // TCP listeners by number
	boxes              map[string]string  // nodes of the running containers by ID
	web                map[string]string  // nodes of the web servers of the host by program
	unread             map[string]bool    // those among them whose entries are not read
	sockets            socketFiles
	processes          map[int]string // nodes of programs without a service by process
	work               *budget
	size               int // the names and networks one lookup may compare
}

// hostPort is a port of the host that belongs to a container.
type hostPort struct {
	c *container
	Bind
}

func newWorld(e engineFacts, l []listener, ports Status, a []address, addr Status, hosts map[string]netip.Addr) *world {
	w := &world{engine: e, listeners: l, portsRead: ports == StatusOK, addresses: a, addrRead: addr == StatusOK, hosts: hosts,
		space: map[string]string{}, members: map[string][]*container{}, nodes: map[string]Node{},
		forwards: map[int][]hostPort{}, declares: map[int][]hostPort{}, listening: map[int][]listener{},
		boxes: map[string]string{}, web: map[string]string{}, processes: map[int]string{}, unread: map[string]bool{}, work: newBudget(context.Background())}
	for _, x := range l {
		if x.proto == "tcp" {
			w.listening[x.port] = append(w.listening[x.port], x)
		}
	}
	for _, c := range e.containers {
		c.nets = map[string]bool{}
		w.size += 20 + len(c.ExtraHosts)
		for _, n := range c.Networks {
			c.nets[n.Name] = true
			w.size += 1 + len(n.Aliases)
		}
		into, list := w.declares, c.declares
		if c.running() {
			into, list = w.forwards, c.forwards
		}
		for _, b := range list {
			if b.Protocol == "tcp" {
				into[b.HostPort] = append(into[b.HostPort], hostPort{c, b})
			}
		}
	}
	for _, c := range e.containers {
		w.space[c.ID] = w.namespace(c, 0)
	}
	for _, c := range e.containers {
		if c.running() {
			w.members[w.space[c.ID]] = append(w.members[w.space[c.ID]], c)
			w.boxes[c.ID] = c.nodeID()
		}
	}
	for _, c := range e.containers {
		n := c.node()
		s := w.space[c.ID]
		n.onHost = s == hostNet
		if s != hostNet && s != c.ID {
			if owner := w.owner(s); owner != nil {
				n.NetOf = owner.nodeID()
			}
		}
		if s != hostNet {
			for _, other := range w.members[s] {
				if other != c && c.running() {
					n.Shares = append(n.Shares, other.nodeID())
				}
			}
		}
		w.add(n)
	}
	return w
}

func (w *world) add(n Node) string {
	if _, known := w.nodes[n.ID]; !known {
		w.order = append(w.order, n.ID)
	}
	w.nodes[n.ID] = n
	return n.ID
}

// namespace is the network a container lives in: its own, the one of the
// host or, with network_mode container:…, the one of another container.
func (w *world) namespace(c *container, depth int) string {
	if c.NetMode == hostNet {
		return hostNet
	}
	other, ok := strings.CutPrefix(c.NetMode, "container:")
	if !ok || depth > 8 {
		return c.ID
	}
	for _, x := range w.engine.containers {
		if x.ID == other || x.Name == other {
			return w.namespace(x, depth+1)
		}
	}
	return "gone:" + other
}

// found is the answer to a lookup: a node, or the reason there is none.
type found struct {
	node   string
	reason string
	// port is the port in the network of the container that was found.
	port int
	// inferred marks a service known only as the owner of a directory.
	inferred bool
}

func gap(reason string) found { return found{reason: reason} }

// resolve finds the target t of a web server in the namespace space.
func (w *world) resolve(space string, t target) found {
	if t.socket != "" {
		if space == hostNet {
			if f := w.bySocket(runPath(t.socket)); f.node != "" {
				return f
			}
		}
		return gap("socket")
	}
	if t.host == "" {
		return gap("target")
	}
	if addr, err := netip.ParseAddr(t.host); err == nil {
		return w.byAddress(space, addr.Unmap(), t.port)
	}
	if space == hostNet {
		return w.fromHost(t)
	}
	return w.fromContainer(space, t)
}

func (w *world) fromHost(t target) found {
	if t.host == "localhost" {
		return w.onHost(netip.AddrFrom4([4]byte{127, 0, 0, 1}), t.port, true)
	}
	if addr, ok := w.hosts[t.host]; ok {
		return w.byAddress(hostNet, addr.Unmap(), t.port)
	}
	return gap("name")
}

func (w *world) fromContainer(space string, t target) found {
	owner := w.owner(space)
	if owner == nil {
		return gap("network")
	}
	for _, line := range owner.ExtraHosts {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			name, value, _ = strings.Cut(line, "=")
		}
		if !strings.EqualFold(name, t.host) {
			continue
		}
		if value == "host-gateway" {
			return w.onHost(w.gateway(), t.port, false)
		}
		if addr, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
			return w.byAddress(space, addr.Unmap(), t.port)
		}
		return gap("name")
	}
	if t.host == "localhost" {
		return w.inside(space, t.port)
	}
	if t.host == "host.docker.internal" {
		return gap("host_internal")
	}
	if !w.engine.read() {
		return gap("engine")
	}
	var match, apart []*container
	for _, c := range w.engine.containers {
		if !w.named(c, t.host, owner) {
			if strings.EqualFold(c.Name, t.host) || c.labels["com.docker.compose.service"] == t.host {
				apart = append(apart, c)
			}
			continue
		}
		match = append(match, c)
	}
	// The engine answers only for running containers.
	if live := slices.DeleteFunc(slices.Clone(match), func(c *container) bool { return !c.running() }); len(live) > 0 {
		match = live
	}
	switch {
	case len(match) == 1:
		return found{node: match[0].nodeID(), port: t.port}
	case len(match) > 1:
		return gap("several")
	case len(apart) > 0:
		if slices.ContainsFunc(apart, func(c *container) bool {
			return slices.ContainsFunc(c.Networks, func(n *network) bool { return n.Name == "bridge" && sharedNetwork(owner, n) })
		}) {
			return gap("default_bridge")
		}
		return gap("no_shared_network")
	}
	return gap("name")
}

// owner is the container whose networks a namespace has.
func (w *world) owner(space string) *container {
	for _, c := range w.engine.containers {
		if c.ID == space {
			return c
		}
	}
	return nil
}

// named reports whether the name server of the engine answers name with c
// for a container on the networks of from. The default bridge has none.
func (w *world) named(c *container, name string, from *container) bool {
	for _, a := range c.Networks {
		if a.Name == "bridge" || !sharedNetwork(from, a) {
			continue
		}
		if strings.EqualFold(c.Name, name) || c.ID[:12] == name ||
			slices.ContainsFunc(a.Aliases, func(s string) bool { return strings.EqualFold(s, name) }) {
			return true
		}
	}
	return false
}

func sharedNetwork(c *container, n *network) bool { return c.nets[n.Name] }

// inside looks a port up in the namespace of a container itself.
func (w *world) inside(space string, port int) found {
	if space == hostNet {
		return w.onHost(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port, true)
	}
	switch list := w.members[space]; len(list) {
	case 0:
		return gap("network")
	case 1:
		return gap("itself")
	default:
		return gap("shared_network")
	}
}

func (w *world) byAddress(space string, addr netip.Addr, port int) found {
	if addr.IsLoopback() || addr.IsUnspecified() {
		if space == hostNet {
			return w.onHost(addr, port, false)
		}
		return w.inside(space, port)
	}
	text := addr.String()
	var match []*container
	for _, c := range w.engine.containers {
		for _, n := range c.Networks {
			if n.IP != text && n.IP6 != text {
				continue
			}
			if owner := w.owner(space); space != hostNet && (owner == nil || !sharedNetwork(owner, n)) {
				return gap("no_shared_network")
			}
			match = append(match, c)
		}
	}
	switch {
	case len(match) == 1:
		return found{node: match[0].nodeID(), port: port}
	case len(match) > 1:
		return gap("several")
	case !w.addrRead:
		return gap("addresses")
	}
	for _, a := range w.addresses {
		if a.prefix.Addr().Unmap() == addr {
			return w.onHost(addr, port, false)
		}
	}
	for _, a := range w.addresses {
		if (a.dev == "docker0" || strings.HasPrefix(a.dev, "br-")) && a.prefix.Contains(addr) {
			if !w.engine.read() {
				return gap("engine")
			}
			return gap("no_container")
		}
	}
	n := Node{ID: "r:" + text, Kind: NodeRemote, Name: text}
	return found{node: w.add(n), port: port}
}

// gateway is the address containers reach the host at: the one of the
// default bridge.
func (w *world) gateway() netip.Addr {
	for _, a := range w.addresses {
		if a.dev == "docker0" && a.prefix.Addr().Is4() {
			return a.prefix.Addr()
		}
	}
	return netip.Addr{}
}

// onHost finds what answers on a port of the host at addr. either also
// accepts the IPv6 loopback, which "localhost" may mean.
func (w *world) onHost(addr netip.Addr, port int, either bool) found {
	if !addr.IsValid() {
		return gap("addresses")
	}
	if !w.work.spend(1 + len(w.forwards[port]) + len(w.declares[port]) + len(w.listening[port])) {
		return gap("target")
	}
	covers := func(f func(netip.Addr) bool) bool { return f(addr) || either && f(netip.IPv6Loopback()) }
	var match []*container
	inner := 0
	for _, b := range w.forwards[port] {
		if covers(b.covers) && !slices.Contains(match, b.c) {
			match, inner = append(match, b.c), b.Port
		}
	}
	if len(match) == 1 {
		return found{node: match[0].nodeID(), port: inner}
	}
	if len(match) > 1 {
		return gap("several")
	}
	for _, l := range w.listening[port] {
		if covers(l.covers) {
			return found{node: w.program(l), port: port}
		}
	}
	if !w.portsRead {
		return gap("ports")
	}
	if !w.engine.read() && w.engine.status != StatusAbsent {
		return gap("engine")
	}
	// Nothing listens. A stopped container that publishes the port when it
	// runs is what is missing.
	for _, b := range w.declares[port] {
		if covers(b.covers) && !slices.Contains(match, b.c) {
			match = append(match, b.c)
		}
	}
	if len(match) == 1 {
		return found{node: match[0].nodeID(), port: port}
	}
	return gap("no_listener")
}
