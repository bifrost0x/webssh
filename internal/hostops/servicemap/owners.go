package servicemap

import (
	"cmp"
	"slices"
	"strings"
)

// ports lists the open ports with their owner where one is known.
func (b *builder) ports() {
	type key struct {
		proto string
		port  int
	}
	type owned struct {
		key
		node string
	}
	// The last container that forwards a port on all addresses and on one.
	type owner struct {
		node string
		seq  int
	}
	all := map[key]owner{}
	one := map[Bind]owner{}
	at := func(k key, address string) Bind { return Bind{Protocol: k.proto, HostPort: k.port, Address: address} }
	seq := 0
	for _, c := range b.w.engine.containers {
		if !c.running() {
			continue
		}
		for _, x := range c.forwards {
			seq++
			k := key{x.Protocol, x.HostPort}
			if x.Everyone {
				all[k] = owner{c.nodeID(), seq}
			}
			one[at(k, x.Address)] = owner{c.nodeID(), seq}
		}
	}
	known := map[owned]bool{}
	var open []int // the listeners of the host itself, by their place in Ports
	from := map[int]listener{}
	for _, l := range b.w.listeners {
		p := Port{Protocol: l.proto, Address: l.address(), Port: l.port, Scope: l.scope(), Program: l.name(), process: l.program, service: b.services[l.unit]}
		k := key{l.proto, l.port}
		by := one[at(k, l.addr.String())]
		if x := all[k]; l.scope() == "all" && x.seq > by.seq {
			by = x
		}
		if by.seq > 0 {
			p.Node, p.Program, p.process = by.node, "", ""
		} else {
			open = append(open, len(b.m.Ports))
			from[len(b.m.Ports)] = l
		}
		known[owned{k, p.Node}] = true
		b.m.Ports = append(b.m.Ports, p)
	}
	b.holders(open, from)
	// Without the userland proxy a published port is a rule of the
	// firewall and no listener.
	for _, c := range b.w.engine.containers {
		if !c.running() {
			continue
		}
		for _, x := range c.forwards {
			k := owned{key{x.Protocol, x.HostPort}, c.nodeID()}
			if known[k] || len(b.m.Ports) >= 2*maxListeners {
				continue
			}
			known[k] = true
			scope := "one"
			if x.Everyone {
				scope = "all"
			} else if strings.HasPrefix(x.Address, "127.") || x.Address == "::1" {
				scope = "local"
			}
			b.m.Ports = append(b.m.Ports, Port{Protocol: x.Protocol, Address: x.Address, Port: x.HostPort, Scope: scope, Node: c.nodeID()})
		}
	}
	slices.SortStableFunc(b.m.Ports, func(x, y Port) int {
		return cmp.Or(cmp.Compare(x.Port, y.Port), cmp.Compare(x.Protocol, y.Protocol), cmp.Compare(x.Address, y.Address))
	})
}

// holders names the program behind each listener of the host. One that
// only uses UDP, as time and name services do, gets no block of its own.
func (b *builder) holders(open []int, from map[int]listener) {
	added := 0
	node := func(l listener) string {
		n := b.w.identify(l)
		if known := b.w.nodes[n.ID]; known.ID != "" {
			return known.ID // a target that was found before, or another port of it
		}
		if id := b.w.webOf(l); id != "" {
			return id
		}
		if l.proto != "tcp" {
			return ""
		}
		if n.Name == "" || added >= maxPrograms {
			return b.w.add(Node{ID: "unknown", Kind: NodeUnknown})
		}
		added++
		return b.w.program(l)
	}
	for _, proto := range []string{"tcp", "udp"} {
		for _, i := range open {
			l, p := from[i], &b.m.Ports[i]
			if l.proto != proto {
				continue
			}
			if p.Node = b.assumed(l); p.Node != "" {
				p.Assumed = true
				continue
			}
			p.Node = node(l)
		}
	}
}

// assumed names the web server for a listener of which at most the account
// is known: the only one of the host, on a port of web servers. A port of
// another account than its own is not its port.
func (b *builder) assumed(l listener) string {
	if l.proto != "tcp" || l.port != 80 && l.port != webPort || l.unit != "" || l.box != "" || l.program != "" || len(b.running) != 1 || b.w.nodes["p:"+itoa(l.port)].ID != "" {
		return ""
	}
	// One in a container on the network of the host can hold it as well.
	if slices.ContainsFunc(b.w.engine.containers, func(c *container) bool {
		kind, _ := kindOf(c)
		return kind != "" && c.running() && b.w.space[c.ID] == hostNet
	}) {
		return ""
	}
	name := sortedKeys(b.running)[0]
	if l.uid != "" && !b.uids[name+" "+l.uid] {
		return ""
	}
	id := "w:" + name
	return b.w.nodes[id].ID
}

// bySocket is the program that listens on a socket file of the host.
func (w *world) bySocket(path string) found {
	name, listens := w.sockets.listening[path]
	if !listens {
		return found{}
	}
	if unit := w.sockets.owner(path); unit != "" {
		return found{node: w.service(unit), inferred: name == ""}
	}
	if name == "" {
		return found{}
	}
	return found{node: w.add(Node{ID: "s:" + clean(path, 200), Kind: NodeProgram, Name: name})}
}

// service is the node of a systemd service: one, however many ports it has.
func (w *world) service(unit string) string {
	if id := w.web[unit]; id != "" && w.unread[id] {
		return id
	}
	return w.add(Node{ID: "u:" + unit, Kind: NodeProgram, Name: unit})
}

// webOf is the web server of the host a listener belongs to.
func (w *world) webOf(l listener) string {
	if id := w.web[l.unit]; id != "" {
		return id
	}
	if l.user != "" {
		return "" // a program of the same name in the login of a user
	}
	return w.web[l.program]
}

// identify tells which block a listener that is no published container
// port belongs to: a container, a service, a process or an account.
func (w *world) identify(l listener) Node {
	if id := w.boxes[l.box]; id != "" {
		return w.nodes[id]
	}
	web := w.webOf(l)
	if w.unread[web] {
		return w.nodes[web]
	}
	n := Node{Kind: NodeProgram, Name: l.name()}
	switch {
	case web != "" || n.Name == "":
	case l.unit != "":
		n.ID = "u:" + l.unit
		return n
	case w.processes[l.pid] != "":
		return w.nodes[w.processes[l.pid]]
	case l.program != "":
	case l.box != "":
		n.ID = "x:" + l.box[:12]
		return n
	default:
		n.ID, n.Account = "a:"+l.account, true
		return n
	}
	n.Publish = []Bind{{Address: l.address(), HostPort: l.port, Port: l.port, Protocol: l.proto, Everyone: l.scope() == "all"}}
	n.ID = "p:" + itoa(l.port)
	if other := w.nodes[n.ID]; other.ID != "" && other.Name != n.Name {
		// Another program has the same port at another address.
		n.ID += "@" + l.address()
	}
	return n
}

// program adds the block of a listener.
func (w *world) program(l listener) string {
	n := w.identify(l)
	if old := w.nodes[n.ID]; old.ID != "" {
		// The same port at another address.
		for _, bind := range n.Publish {
			if len(old.Publish) > 0 && bind.HostPort == old.Publish[0].HostPort && !slices.Contains(old.Publish, bind) {
				old.Publish = append(old.Publish, bind)
				w.add(old)
			}
		}
		return n.ID
	}
	if l.pid > 0 && l.program != "docker-proxy" {
		w.processes[l.pid] = n.ID
	}
	return w.add(n)
}
