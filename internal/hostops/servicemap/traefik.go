package servicemap

import (
	"net"
	"path"
	"slices"
	"strings"
)

// traefikReader collects what one Traefik serves.
type traefikReader struct {
	proxy  string
	static traefikStatic
	out    nginxResult
	work   *budget
	// services by "name@provider"; a container for Docker, URLs for a file.
	services map[string]traefikService
}

type traefikService struct {
	container *container
	port      int
	urls      []string
	reason    string
	source    Evidence
}

type traefikRouter struct {
	rule, service, provider string
	entry                   []string
	tls                     bool
	source                  Evidence
	block                   int
	group                   string // equal for the containers of one service
}

func (r *traefikReader) note(code, at string) {
	n := Note{Code: code, At: clean(at, 200)}
	if len(r.out.notes) < 50 && !slices.Contains(r.out.notes, n) {
		r.out.notes = append(r.out.notes, n)
	}
}

// readTraefik evaluates the container labels and the files of one Traefik.
func readTraefik(proxy string, own *container, s *section, all []*container, work *budget) nginxResult {
	files, left := s.files, s.left
	r := &traefikReader{proxy: proxy, work: work, static: readStatic(own, files, slices.Concat(left, s.denied)), services: map[string]traefikService{}}
	r.out.files = len(files)
	static := &r.static
	if static.unknown != "" {
		r.note("static", static.unknown)
	}
	for _, name := range static.others {
		r.note("provider", name)
	}
	var routers []traefikRouter
	if static.docker || static.unknown != "" {
		if static.endpoint != "" && !strings.HasPrefix(static.endpoint, "unix://") {
			r.note("endpoint", "")
		}
		if static.constraints {
			r.note("constraints", "")
		}
		if static.docker && static.exposed && !static.constraints {
			r.note("exposed_by_default", "")
		}
		for _, c := range all {
			routers = append(routers, r.labels(c)...)
		}
	}
	routers = append(routers, r.dynamic(files, left)...)
	for i, x := range routers {
		if !work.spend(1 + len(x.rule)) {
			r.note("too_large", "")
			break
		}
		x.block = i + 1
		r.route(x)
	}
	return r.out
}

// labels reads the routers and services a container declares.
func (r *traefikReader) labels(c *container) []traefikRouter {
	if !r.work.spend(1 + len(c.labels)) {
		r.note("too_large", "")
		return nil
	}
	enabled, set := c.labels["traefik.enable"]
	if set && !strings.EqualFold(enabled, "true") || !set && !r.static.exposed {
		return nil
	}
	names := map[string]map[string]string{}
	services := map[string]int{}
	for _, key := range sortedKeys(c.labels) {
		p := strings.Split(key, ".")
		switch {
		case len(p) > 1 && p[0] == "traefik" && (p[1] == "tcp" || p[1] == "udp"):
			r.note("tcp", c.Name)
		case len(p) >= 5 && p[1] == "http" && p[2] == "routers":
			if names[p[3]] == nil {
				names[p[3]] = map[string]string{}
			}
			names[p[3]][p[4]] = c.labels[key]
			if p[4] == "tls" && len(p) > 5 {
				names[p[3]]["tls"] = "true"
			}
		case len(p) == 7 && p[2] == "services":
			if p[6] == "port" {
				services[p[3]] = atoi(c.labels[key])
			} else if _, ok := services[p[3]]; !ok {
				services[p[3]] = 0
			}
		}
	}
	at := Evidence{Node: c.nodeID()}
	low := c.lowestPort()
	add := func(name string, port int) {
		v := traefikService{container: c, port: port, source: at}
		if port <= 0 {
			v.port = low
		}
		r.services[name+"@docker/"+c.ID] = v
		old, ok := r.services[name+"@docker"]
		switch {
		case !ok || old.container == c || c.running() && !old.container.running():
			r.services[name+"@docker"] = v
		case c.running() || !old.container.running():
			// Several containers of one service share the load.
			old.reason = "several"
			r.services[name+"@docker"] = old
		}
	}
	for name, port := range services {
		add(name, port)
	}
	if len(services) == 0 {
		add("container "+c.ID, 0)
	}
	var out []traefikRouter
	for _, name := range sortedKeys(names) {
		l := names[name]
		x := traefikRouter{rule: l["rule"], service: l["service"], provider: "docker", tls: l["tls"] != "" && !strings.EqualFold(l["tls"], "false"),
			source: Evidence{Node: c.nodeID(), Label: clean("traefik.http.routers."+name+".rule", 160)}}
		if l["entrypoints"] != "" {
			for e := range strings.SplitSeq(l["entrypoints"], ",") {
				x.entry = append(x.entry, strings.ToLower(strings.TrimSpace(e)))
			}
		}
		if x.rule == "" {
			r.note("default_rule", c.Name)
			continue
		}
		x.group = "\x00" + name + "\x00" + x.rule + "\x00" + x.service
		if x.service == "" {
			if x.group += c.ID; len(services) == 1 || c.labels["com.docker.compose.service"] != "" {
				x.group = "\x00" + name + "\x00" + x.rule + "\x00" + strings.Join(sortedKeys(services), ",") +
					"\x00" + c.labels["com.docker.compose.project"] + "\x00" + c.labels["com.docker.compose.service"]
			}
			switch len(services) {
			case 0:
				x.service = "container " + c.ID
			case 1:
				for only := range services {
					x.service = only + "@docker/" + c.ID
				}
			}
		}
		out = append(out, x)
	}
	if len(names) == 0 && set {
		r.note("default_rule", c.Name)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// dynamic reads the files of the file provider.
func (r *traefikReader) dynamic(files []file, left []string) []traefikRouter {
	s := r.static
	if s.fileName == "" && s.fileDir == "" {
		return nil
	}
	var out []traefikRouter
	found := false
	wanted := func(name string) bool {
		return s.fileName != "" && name == path.Clean(s.fileName) ||
			s.fileDir != "" && strings.HasPrefix(name, strings.TrimSuffix(path.Clean(s.fileDir), "/")+"/")
	}
	for _, l := range left {
		if ext := path.Ext(l); wanted(l) && (strings.HasSuffix(l, "/") || ext == ".yml" || ext == ".yaml" || ext == ".toml") {
			found = true
			r.note("include", l)
		}
	}
	for _, f := range files {
		if !wanted(f.path) {
			continue
		}
		found = true
		if !r.work.spend(len(f.text)) {
			r.note("too_large", f.path)
			break
		}
		if strings.HasSuffix(f.path, ".toml") {
			r.note("toml", f.path)
			continue
		}
		if !strings.HasSuffix(f.path, ".yml") && !strings.HasSuffix(f.path, ".yaml") {
			continue
		}
		v, err := parseYAML(f.text)
		if err != nil || strings.Contains(f.text, "{{") {
			r.note("yaml", f.path)
			continue
		}
		if len(v.get("tcp").keys)+len(v.get("udp").keys) > 0 {
			r.note("tcp", f.path)
		}
		services := v.get("http", "services").keys
		for _, name := range sortedKeys(services) {
			x := traefikService{source: Evidence{File: f.path, Line: services[name].line}}
			for _, u := range services[name].get("loadbalancer", "servers").list {
				if url := u.get("url").text; url != "" {
					x.urls = append(x.urls, url)
				}
			}
			if len(x.urls) == 0 {
				x.reason = "service_kind"
			}
			r.services[name+"@file"] = x
		}
		routers := v.get("http", "routers").keys
		for _, name := range sortedKeys(routers) {
			q := routers[name]
			_, tls := q.keys["tls"]
			x := traefikRouter{rule: q.get("rule").text, service: q.get("service").text, provider: "file", tls: tls && q.get("tls").text != "false",
				source: Evidence{File: f.path, Line: q.line}}
			for _, e := range q.get("entrypoints").list {
				x.entry = append(x.entry, strings.ToLower(e.text))
			}
			out = append(out, x)
		}
	}
	if !found {
		r.note("file_provider", clean(s.fileName+s.fileDir, 200))
	}
	return out
}

func (r *traefikReader) route(x traefikRouter) {
	room := maxRoutes - len(r.out.routes)
	if room <= 0 {
		r.note("too_large", "")
		return
	}
	matches, ok := parseRule(x.rule)
	if !ok {
		r.note("rule", x.source.Label+x.source.File)
		return
	}
	base := Route{Proxy: r.proxy, Kind: RouteForward, TLS: x.tls, Source: x.source, group: x.group, block: x.block}
	for _, name := range x.entry[:min(len(x.entry), maxListen)] {
		port := entryPort(r.static.entry[name])
		if port <= 0 {
			// Its port was not read; the name still tells two apart.
			base.listen = append(base.listen, clean(name, 60))
			continue
		}
		base.listen = append(base.listen, net.JoinHostPort("", itoa(port)))
		if x.tls || port == 443 {
			base.TLS, base.tlsPort = true, port
		}
	}
	if base.TLS && base.tlsPort == 0 {
		base.tlsPort = 443
	}
	name := strings.ToLower(x.service)
	if !strings.Contains(name, "@") {
		name += "@" + x.provider
	}
	service, known := r.services[name]
	type hop struct {
		t      target
		to     *container
		reason string
	}
	var hops []hop
	switch {
	case strings.HasSuffix(name, "@internal"):
		hops = []hop{{reason: "internal"}}
	case !known || x.service == "":
		hops = []hop{{reason: "service"}}
	case service.reason != "":
		hops = []hop{{reason: service.reason}}
	case service.container != nil:
		h := hop{to: service.container, t: target{host: strings.ToLower(service.container.Name), port: service.port}}
		if service.port <= 0 {
			h.reason = "port"
		}
		if r.static.unknown != "" || r.static.constraints {
			h.reason, h.to = "static", nil
		}
		hops = []hop{h}
	default:
		// Each makes an entry; one beyond the room shows that some are left out.
		for _, u := range service.urls[:min(len(service.urls), room+1)] {
			t, ok := parseTarget(u, "http")
			h := hop{t: t}
			if !ok {
				h.reason, h.t = "target", target{}
			}
			hops = append(hops, h)
		}
	}
	for _, m := range matches {
		hosts, paths := m.hosts, m.paths
		if len(hosts) == 0 {
			hosts = []string{""}
		}
		if len(paths) == 0 {
			paths = []string{"/"}
		}
		for _, host := range hosts {
			for _, p := range paths {
				for _, h := range hops {
					if len(r.out.routes) >= maxRoutes {
						r.note("too_large", "")
						return
					}
					y := base
					y.Domain, y.Path, y.Conditional = clean(host, 253), clean(p, 120), m.other
					y.target, y.Target, y.Reason = h.t, h.t.show(), h.reason
					if h.to != nil && h.reason == "" {
						y.To = h.to.nodeID()
					}
					r.out.routes = append(r.out.routes, y)
				}
			}
		}
	}
}

// entryPort reads ":443", "0.0.0.0:443" or ":443/tcp".
func entryPort(s string) int {
	s, _, _ = strings.Cut(s, "/")
	return atoi(s[strings.LastIndexByte(s, ':')+1:])
}
