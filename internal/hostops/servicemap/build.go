package servicemap

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

// webserver is one web server with the network it forwards from.
type webserver struct {
	kind  string
	node  string
	space string
	own   *container
}

// Build turns the output of the program into the map. ok is false for
// output that is not one of the program and when ctx ends first.
func Build(ctx context.Context, out string, now time.Time) (*Map, bool) {
	rep, ok := parseReport(out)
	if !ok {
		return nil, false
	}
	m := &Map{ScannedAt: now.Unix(), Sources: []Source{}, Nodes: []Node{}, Routes: []Route{}, Links: []Link{}, Ports: []Port{}, Findings: []Finding{}}
	if !rep.usable {
		m.Sources = append(m.Sources, Source{Kind: "server", Status: StatusUnsupported})
		return m, true
	}
	if !rep.complete {
		m.Sources = append(m.Sources, Source{Kind: "server", Status: StatusTimeout})
	}
	if s := rep.sections["host"]; s != nil {
		for _, l := range s.lines {
			if v, ok := strings.CutPrefix(l, "uid="); ok {
				m.Root = v == "0"
			} else if v, ok := strings.CutPrefix(l, "name="); ok {
				m.Hostname = clean(v, 64)
			}
		}
	}
	engine := parseEngine(rep.sections["docker"])
	listeners, portStatus := parsePorts(rep.sections["ports"])
	addresses, addrStatus := parseAddresses(rep.sections["addresses"])
	w := newWorld(engine, listeners, portStatus, addresses, addrStatus, parseHosts(rep.sections["hosts"]))
	m.Unstable = engine.unstable
	m.Sources = append(m.Sources, Source{Kind: "docker", Status: engine.status}, Source{Kind: "ports", Status: portStatus})
	if addrStatus != StatusOK {
		m.Sources = append(m.Sources, Source{Kind: "addresses", Status: addrStatus})
	}
	if s := rep.sections["podman"]; s != nil {
		m.Sources = append(m.Sources, Source{Kind: "podman", Status: s.status})
	}
	b := &builder{m: m, w: w, rep: rep, work: newBudget(ctx)}
	w.work = b.work
	b.webservers()
	b.links()
	b.ports()
	for _, id := range w.order {
		m.Nodes = append(m.Nodes, w.nodes[id])
	}
	b.checks()
	m.complete()
	return m, ctx.Err() == nil
}

// complete says whether no source left a gap.
func (m *Map) complete() {
	m.Complete = !m.Unstable
	for _, s := range m.Sources {
		if s.Status != StatusOK && s.Status != StatusAbsent {
			m.Complete = false
		}
	}
}

type builder struct {
	m    *Map
	w    *world
	rep  report
	work *budget
	// programs of the host that are web servers, by name
	running map[string]bool
}

// kindOf tells which web server an image is; read says whether the map
// reads its configuration.
func kindOf(c *container) (kind string, read bool) {
	repo, base := c.repository(), c.base()
	switch {
	case strings.Contains(base, "nginx-proxy-manager") || base == "npmplus":
		return "npm", true
	case base == "nginx" || base == "nginx-unprivileged":
		return "nginx", true
	case base == "traefik":
		return "traefik", true
	case base == "caddy":
		return "caddy", true
	case strings.Contains(base, "caddy-docker-proxy"):
		return "caddy-docker-proxy", false
	case base == "openresty" || base == "angie" || base == "swag" || base == "haproxy" || base == "httpd" || base == "cloudflared" || base == "envoy" || base == "zoraxy" || base == "bunkerweb":
		return base, false
	case repo == "jwilder/nginx-proxy" || repo == "nginxproxy/nginx-proxy":
		return "nginx-proxy", false
	}
	return "", false
}

// officialNginx are images whose main file is known to include conf.d.
func officialNginx(c *container) bool {
	switch c.repository() {
	case "nginx", "library/nginx", "docker.io/nginx", "docker.io/library/nginx", "nginxinc/nginx-unprivileged", "docker.io/nginxinc/nginx-unprivileged":
		return true
	}
	return false
}

func (b *builder) webservers() {
	b.running = map[string]bool{}
	if s := b.rep.sections["programs"]; s != nil {
		for _, name := range s.lines {
			b.running[clean(name, 32)] = true
		}
	}
	for _, kind := range []string{"nginx", "caddy", "traefik"} {
		s := b.rep.sections["config "+kind+" host"]
		if s == nil && !b.running[kind] {
			continue
		}
		// Files without the program are leftovers of a package.
		if !b.running[kind] {
			continue
		}
		id := b.w.add(Node{ID: "w:" + kind, Kind: NodeWebServer, Name: kind, Proxy: kind, State: "running"})
		b.read(webserver{kind: kind, node: id, space: hostNet}, s)
	}
	for _, name := range sortedKeys(b.running) {
		switch name {
		case "nginx", "caddy", "traefik":
		default:
			b.m.Sources = append(b.m.Sources, Source{Kind: name, Status: StatusUnsupported,
				Node: b.w.add(Node{ID: "w:" + name, Kind: NodeWebServer, Name: name, Proxy: name, State: "running"})})
		}
	}
	for _, c := range b.w.engine.containers {
		kind, read := kindOf(c)
		if kind == "" || !c.running() {
			continue
		}
		n := b.w.nodes[c.nodeID()]
		n.Proxy = kind
		b.w.add(n)
		if !read {
			b.m.Sources = append(b.m.Sources, Source{Kind: kind, Node: n.ID, Status: StatusUnsupported})
			continue
		}
		b.read(webserver{kind: kind, node: n.ID, space: b.w.space[c.ID], own: c}, b.sectionOf(c.ID))
	}
}

// sectionOf joins the configuration sections of one container.
func (b *builder) sectionOf(id string) *section {
	var out *section
	for _, name := range b.rep.order {
		if !strings.HasPrefix(name, "config ") || !strings.HasSuffix(name, " "+id) {
			continue
		}
		s := b.rep.sections[name]
		if out == nil {
			out = &section{status: StatusOK}
		}
		out.files = append(out.files, s.files...)
		out.denied = append(out.denied, s.denied...)
		out.roots = append(out.roots, s.roots...)
		out.left = append(out.left, s.left...)
		out.skipped = out.skipped || s.skipped
		if s.status != StatusOK {
			out.status = s.status
		}
	}
	return out
}

func (b *builder) read(ws webserver, s *section) {
	src := Source{Kind: ws.kind, Node: ws.node, Status: StatusOK}
	if s == nil {
		s = &section{status: StatusOK}
	}
	var res nginxResult
	switch {
	case ws.kind == "traefik":
		res = readTraefik(ws.node, ws.own, s, b.w.engine.containers, b.work)
		if !b.w.engine.read() {
			res.notes = append(res.notes, Note{Code: "engine"})
		}
	case len(s.files) == 0:
		// Nothing was mounted, or nothing of it could be read.
		src.Status = StatusUnsupported
		if len(s.denied) > 0 {
			src.Status = StatusDenied
		} else {
			res.notes = append(res.notes, Note{Code: "in_image"})
		}
	case ws.kind == "npm":
		res = readNPM(ws.node, s, b.work)
	case ws.kind == "caddy":
		res = readCaddy(ws.node, s, b.work)
	default:
		res = readNginx(ws.node, s, ws.own != nil && officialNginx(ws.own), b.work)
	}
	// The browser gets one map, however many web servers there are.
	if room := maxAllRoutes - len(b.m.Routes); len(res.routes) > room {
		res.routes = res.routes[:room]
		res.notes = append(res.notes, Note{Code: "too_large"})
	}
	src.Files, src.Notes = res.files, res.notes
	for _, d := range s.denied {
		src.Notes = append(src.Notes, Note{Code: "denied", At: d})
	}
	switch {
	case src.Status != StatusOK:
	case s.status != StatusOK:
		src.Status = s.status
	case s.skipped:
		src.Status = StatusTruncated
	case len(src.Notes) > 0:
		src.Status = StatusPartial
	}
	at := len(b.m.Sources)
	b.m.Sources = append(b.m.Sources, src)
	for _, r := range res.routes {
		if !b.work.spend(1 + b.w.size) {
			b.cut(at)
			return
		}
		if r.Kind == RouteForward && r.To == "" && r.Reason == "" {
			f := b.w.resolve(ws.space, r.target)
			if b.work.over() {
				b.cut(at)
				return
			}
			r.To, r.Reason = f.node, f.reason
			if f.port > 0 {
				r.target.port = f.port
			}
		}
		if r.Source.Node == "" && ws.own != nil {
			r.Source.Node = ws.node
		}
		b.m.Routes = append(b.m.Routes, r)
	}
	if !b.compete(ws.node) {
		b.cut(at)
	}
}

// cut names a source whose evaluation took too much work.
func (b *builder) cut(source int) {
	s := &b.m.Sources[source]
	if s.Status == StatusOK {
		s.Status = StatusPartial
	}
	s.Notes = append(s.Notes, Note{Code: "too_large"})
}

// links adds the volumes and the declared start dependencies.
func (b *builder) links() {
	byService := map[string][]*container{}
	for _, c := range b.w.engine.containers {
		key := c.labels["com.docker.compose.project"] + "\x00" + c.labels["com.docker.compose.service"]
		byService[key] = append(byService[key], c)
	}
	for _, c := range b.w.engine.containers {
		for _, v := range c.Mounts {
			n := Node{Kind: NodeVolume}
			switch {
			case v.Type == "volume" && v.Name != "":
				n.ID, n.Name = "v:"+clean(v.Name, 200), clean(v.Name, 200)
				if fullID(v.Name) {
					n.Name = v.Name[:12]
				}
			case v.Type == "bind" && dataMount(v):
				n.ID, n.Name, n.Bind = "b:"+clean(v.Source, 300), clean(v.Source, 300), true
			default:
				continue
			}
			if len(b.m.Links) >= maxLinks {
				return
			}
			b.m.Links = append(b.m.Links, Link{From: c.nodeID(), To: b.w.add(n), Kind: LinkMount, At: clean(v.Target, 200)})
		}
		project := c.labels["com.docker.compose.project"]
		seen := map[string]bool{}
		for entry := range strings.SplitSeq(c.labels["com.docker.compose.depends_on"], ",") {
			service, condition, _ := strings.Cut(entry, ":")
			if service == "" || seen[service] {
				continue
			}
			seen[service] = true
			for _, d := range byService[project+"\x00"+service] {
				if len(b.m.Links) >= maxLinks {
					return
				}
				b.m.Links = append(b.m.Links, Link{From: c.nodeID(), To: d.nodeID(), Kind: LinkDepends, Once: strings.HasPrefix(condition, "service_completed_successfully")})
			}
		}
	}
}

// dataMount leaves out what every other container mounts from the host.
func dataMount(m *mount) bool {
	for _, p := range []string{"/etc/localtime", "/etc/timezone", "/proc", "/sys", "/dev", "/run", "/var/run", "/"} {
		if m.Source == p || p != "/" && strings.HasPrefix(m.Source, p+"/") {
			return false
		}
	}
	return true
}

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
	for _, l := range b.w.listeners {
		p := Port{Protocol: l.proto, Address: l.address(), Port: l.port, Scope: l.scope(), Program: l.program}
		k := key{l.proto, l.port}
		by := one[at(k, l.addr.String())]
		if x := all[k]; l.scope() == "all" && x.seq > by.seq {
			by = x
		}
		if by.seq > 0 {
			p.Node, p.Program = by.node, ""
		}
		if p.Program == "docker-proxy" {
			p.Program = ""
		}
		known[owned{k, p.Node}] = true
		b.m.Ports = append(b.m.Ports, p)
	}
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
