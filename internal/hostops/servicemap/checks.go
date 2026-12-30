package servicemap

import (
	"slices"
	"strings"
)

// compete marks the routes of one web server that claim the same domain
// and path on the same address: which of them answers depends on rules the
// map does not work out, so none of them keeps a target.
// It is false when there is too much to compare.
func (b *builder) compete(proxy string) bool {
	routes := b.m.Routes
	alive := func(r Route) bool {
		n, ok := b.w.nodes[r.To]
		return !ok || n.Kind != NodeContainer || n.State == "running"
	}
	traefik := b.w.nodes[proxy].Proxy == "traefik"
	same := func(x, y Route) bool {
		if x.Proxy != y.Proxy || x.Conditional || y.Conditional {
			return false
		}
		if traefik && x.TLS != y.TLS {
			return false // a router takes either encrypted requests or the others
		}
		if x.site != 0 && x.site == y.site && x.Kind != y.Kind {
			return false // Caddy sorts the directives of a site by their kind
		}
		return len(x.listen) == 0 || len(y.listen) == 0 || slices.ContainsFunc(x.listen, func(a string) bool { return slices.Contains(y.listen, a) })
	}
	drop := map[int]bool{}
	clash := map[int]bool{}
	first := slices.IndexFunc(routes, func(r Route) bool { return r.Proxy == proxy })
	if first < 0 {
		return true
	}
	done := true
	byName := map[string][]int{}
	for i := first; i < len(routes); i++ {
		key := routes[i].Domain + "\x00" + routes[i].Path
		for _, j := range byName[key] {
			x, y := routes[j], routes[i]
			if done = done && b.work.spend(1+len(x.listen)*len(y.listen)); !done {
				break
			}
			if !same(x, y) {
				continue
			}
			switch {
			case x.group != "" && !alive(x) && alive(y):
				// Labels of a stopped container count for nothing.
				drop[j] = true
			case y.group != "" && !alive(y) && alive(x):
				drop[i] = true
			case x.group != "" && x.group == y.group:
			case x.group == "" && sameBlock(x, y):
				// Members of one upstream share the load.
			default:
				clash[i], clash[j] = true, true
			}
		}
		byName[key] = append(byName[key], i)
	}
	kept := routes[:first:first]
	for i := first; i < len(routes); i++ {
		if drop[i] {
			continue
		}
		if clash[i] {
			routes[i].To, routes[i].Reason = "", "competing"
		}
		kept = append(kept, routes[i])
	}
	b.m.Routes = kept
	return done
}

func sameBlock(x, y Route) bool { return x.block != 0 && x.block == y.block }

// dataStores are images of databases by the last element of their name.
var dataStores = []string{"postgres", "postgresql", "postgis", "timescaledb", "mysql", "mariadb", "percona", "mongo", "mongodb", "redis", "valkey",
	"keydb", "memcached", "elasticsearch", "opensearch", "influxdb", "clickhouse-server", "couchdb", "cassandra", "neo4j", "etcd"}

// engineProxies are images that pass the interface of the engine on.
var engineProxies = []string{"docker-socket-proxy", "socket-proxy"}

func (b *builder) find(f Finding) { b.m.Findings = append(b.m.Findings, f) }

// checks derives the findings. Each needs facts that were read; an
// unread source only ever leaves findings out.
func (b *builder) checks() {
	routed := map[string]map[int]bool{}
	for i := range b.m.Routes {
		r := &b.m.Routes[i]
		r.ID = "d" + itoa(i)
		n, ok := b.w.nodes[r.To]
		if ok {
			if routed[r.To] == nil {
				routed[r.To] = map[int]bool{}
			}
			routed[r.To][r.target.port] = true
		}
		switch {
		case ok && n.Kind == NodeContainer && !slices.Contains([]string{"running", "restarting"}, n.State):
			b.find(Finding{Code: "target_stopped", Severity: SeverityCritical, Node: n.ID, Route: r.ID})
		case ok && n.Health == "unhealthy" && r.group != "":
			// Traefik skips such containers; one a file names it does not know.
			b.find(Finding{Code: "target_left_out", Severity: SeverityCritical, Node: n.ID, Route: r.ID})
		case r.Reason == "no_listener":
			b.find(Finding{Code: "no_listener", Severity: SeverityCritical, Route: r.ID, Port: r.target.port})
		case r.Reason == "competing":
			b.find(Finding{Code: "competing", Severity: SeverityWarning, Route: r.ID})
		}
	}
	for _, c := range b.w.engine.containers {
		if c.State == "restarting" {
			b.find(Finding{Code: "restarting", Severity: SeverityCritical, Node: c.nodeID()})
		}
		if !c.running() {
			continue
		}
		if c.Health == "unhealthy" {
			b.find(Finding{Code: "unhealthy", Severity: SeverityWarning, Node: c.nodeID()})
		}
		open := map[int]bool{}
		for _, p := range c.forwards {
			if !p.Everyone || p.Protocol != "tcp" || open[p.HostPort] {
				continue
			}
			open[p.HostPort] = true
			switch {
			case slices.Contains(dataStores, c.base()):
				b.find(Finding{Code: "data_port_open", Severity: SeverityCritical, Node: c.nodeID(), Port: p.HostPort})
			case slices.Contains(engineProxies, c.base()):
				b.find(Finding{Code: "engine_open", Severity: SeverityCritical, Node: c.nodeID(), Port: p.HostPort})
			case routed[c.nodeID()][p.Port]:
				b.find(Finding{Code: "around_webserver", Severity: SeverityWarning, Node: c.nodeID(), Port: p.HostPort})
			}
		}
		if slices.ContainsFunc(c.Mounts, func(m *mount) bool { return strings.HasSuffix(m.Source, "/docker.sock") }) {
			b.find(Finding{Code: "engine_access", Severity: SeverityInfo, Node: c.nodeID()})
		}
	}
	b.m.sortFindings()
}

func (m *Map) sortFindings() {
	rank := map[string]int{SeverityCritical: 0, SeverityWarning: 1, SeverityInfo: 2}
	slices.SortStableFunc(m.Findings, func(x, y Finding) int { return rank[x.Severity] - rank[y.Severity] })
}
