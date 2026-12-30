package servicemap

import (
	"net"
	"slices"
	"strings"
)

// caddyResult is what one Caddy serves.
type caddyResult = nginxResult

type caddyReader struct {
	proxy  string
	parser *caddyParser
	routes []Route
	blocks int
	sites  int
}

const caddyMain = "/etc/caddy/Caddyfile"

// readCaddy reads a Caddyfile and what it imports.
func readCaddy(proxy string, s *section, work *budget) caddyResult {
	p := &caddyParser{files: fileMap(s.files), roots: s.roots, left: s.left, work: work}
	r := &caddyReader{proxy: proxy, parser: p}
	if _, ok := p.files[caddyMain]; !ok {
		p.note("main_file", caddyMain)
		return caddyResult{notes: p.notes, files: len(s.files)}
	}
	nodes := p.parse(caddyMain)
	snippets := map[string][]caddyNode{}
	collect := func(list []caddyNode) []caddyNode {
		return slices.DeleteFunc(slices.Clone(list), func(n caddyNode) bool {
			if len(n.words) != 1 || !strings.HasPrefix(n.words[0], "(") || !strings.HasSuffix(n.words[0], ")") {
				return false
			}
			snippets[strings.Trim(n.words[0], "()")] = n.block
			return true
		})
	}
	nodes = collect(nodes)
	nodes = collect(p.imports(nodes, snippets))
	// A file with one site may leave out its braces.
	if len(nodes) > 0 && nodes[0].block == nil {
		nodes = []caddyNode{{words: nodes[0].words, block: nodes[1:], file: nodes[0].file, line: nodes[0].line}}
	}
	for i, n := range nodes {
		switch {
		case n.block == nil:
			p.note("syntax", n.file)
		case len(n.words) == 0:
			if i == 0 {
				r.options(n)
			}
		default:
			r.site(n)
		}
	}
	return caddyResult{routes: dropRedirects(r.routes), notes: p.notes, files: len(s.files)}
}

// options are the global settings; those that change what a site listens
// on or bring sites from elsewhere are named as gaps.
func (r *caddyReader) options(n caddyNode) {
	for _, o := range n.block {
		if len(o.words) == 0 {
			continue
		}
		switch o.words[0] {
		case "http_port", "https_port", "layer4", "docker", "auto_https":
			r.parser.note("option", o.words[0])
		}
	}
}

func (r *caddyReader) site(n caddyNode) {
	var sites []Route
	r.sites++
	for _, w := range n.words {
		for a := range strings.SplitSeq(w, ",") {
			if a == "" {
				continue
			}
			if len(sites) >= maxRoutes {
				r.parser.note("too_large", n.file)
				break
			}
			if strings.ContainsAny(a, "{}$") {
				r.parser.note("variable", n.file)
				continue
			}
			s, shown, ok := caddyAddress(a)
			if !ok {
				r.parser.note("syntax", n.file)
				continue
			}
			sites = append(sites, Route{Proxy: r.proxy, Domain: s.host, Path: shown, TLS: s.tls, tlsPort: s.port, site: r.sites,
				listen: []string{net.JoinHostPort("", itoa(s.port))}})
		}
	}
	if len(sites) > 0 {
		r.block(sites, n.block, map[string]caddyMatcher{})
	}
}

// caddyMatcher is a named matcher as far as the map shows it.
type caddyMatcher struct {
	hosts, paths []string
	other        bool
}

func caddyMatch(words []string, m caddyMatcher) caddyMatcher {
	if len(words) == 0 {
		return m
	}
	switch words[0] {
	case "host":
		m.hosts = append(m.hosts, words[1:]...)
	case "path":
		m.paths = append(m.paths, words[1:]...)
	default:
		m.other = true
	}
	return m
}

// narrow applies a matcher to the sites a block is for.
func (r *caddyReader) narrow(sites []Route, m caddyMatcher) []Route {
	var out []Route
	for _, s := range sites {
		if !r.parser.work.spend(1 + len(m.hosts)) {
			r.parser.note("too_large", "")
			return out
		}
		hosts := []string{s.Domain}
		if len(m.hosts) > 0 {
			hosts = hosts[:0]
			for _, h := range m.hosts {
				if h = strings.ToLower(h); underDomain(h, s.Domain) && !strings.ContainsAny(h, "{}") {
					hosts = append(hosts, h)
				}
			}
		}
		paths := []string{s.Path}
		if len(m.paths) > 0 {
			paths = m.paths
		}
		for _, h := range hosts {
			for _, p := range paths {
				if len(out) >= maxRoutes || !r.parser.work.spend(10) {
					r.parser.note("too_large", "")
					return out
				}
				x := s
				x.Domain, x.Path, x.Conditional = h, p, s.Conditional || m.other
				out = append(out, x)
			}
		}
	}
	return out
}

// underDomain reports whether a site for domain answers for host.
func underDomain(host, domain string) bool {
	if domain == "" || host == domain {
		return true
	}
	suffix, ok := strings.CutPrefix(domain, "*")
	if !ok {
		return false
	}
	label, ok := strings.CutSuffix(host, suffix)
	return ok && label != "" && !strings.Contains(label, ".")
}

func (r *caddyReader) block(sites []Route, nodes []caddyNode, outer map[string]caddyMatcher) {
	if !r.parser.work.spend(1 + len(nodes) + len(outer)) {
		r.parser.note("too_large", "")
		return
	}
	matchers := map[string]caddyMatcher{}
	for k, v := range outer {
		matchers[k] = v
	}
	for _, n := range nodes {
		if len(n.words) > 0 && strings.HasPrefix(n.words[0], "@") {
			m := caddyMatch(n.words[1:], caddyMatcher{})
			for _, c := range n.block {
				m = caddyMatch(c.words, m)
			}
			matchers[n.words[0]] = m
		}
	}
	// Files are what is left when nothing forwards a request.
	forwarded := slices.ContainsFunc(nodes, func(n caddyNode) bool {
		return len(n.words) > 0 && (n.words[0] == "reverse_proxy" || n.words[0] == "php_fastcgi") && (len(n.words) == 1 || !caddyMatches(n.words[1]))
	})
	for _, n := range nodes {
		if len(n.words) == 0 {
			continue
		}
		name, args := n.words[0], n.words[1:]
		switch name {
		case "reverse_proxy", "php_fastcgi", "handle", "handle_path", "route", "redir", "file_server", "respond":
		default:
			continue
		}
		here := sites
		if len(args) > 0 {
			m, matched := matchers[args[0]]
			switch {
			case args[0] == "*":
				matched = true
			case strings.HasPrefix(args[0], "/"):
				m, matched = caddyMatcher{paths: args[:1]}, name != "redir" || len(args) > 1
			case strings.HasPrefix(args[0], "@") && !matched:
				m, matched = caddyMatcher{other: true}, true
			}
			if matched {
				here, args = r.narrow(sites, m), args[1:]
			}
		}
		switch name {
		case "handle", "handle_path", "route":
			r.block(here, n.block, matchers)
		case "reverse_proxy", "php_fastcgi":
			r.forward(here, n, name, args)
		case "redir":
			r.add(here, Route{Kind: RouteRedirect, Source: Evidence{File: n.file, Line: n.line}}, target{})
		case "file_server":
			if forwarded && (len(n.words) == 1 || !caddyMatches(n.words[1])) {
				continue
			}
			r.add(here, Route{Kind: RouteStatic, Source: Evidence{File: n.file, Line: n.line}}, target{})
		}
	}
}

// caddyMatches reports whether the first word after a directive limits it
// to some requests.
func caddyMatches(w string) bool { return strings.HasPrefix(w, "/") || strings.HasPrefix(w, "@") }

// caddyPath shows a path matcher. Without a "*" it stands for that one
// path only.
func caddyPath(p string) string {
	switch {
	case p == "" || p == "*" || p == "/*":
		return "/"
	case strings.Contains(p, "*"):
		return p
	}
	return exact + p
}

func (r *caddyReader) forward(sites []Route, n caddyNode, name string, args []string) {
	at := Evidence{File: n.file, Line: n.line}
	type upstream struct {
		addr string
		at   Evidence
	}
	var list []upstream
	for _, a := range args {
		list = append(list, upstream{a, at})
	}
	dynamic := false
	for _, c := range n.block {
		if len(c.words) == 0 {
			continue
		}
		switch c.words[0] {
		case "to":
			for _, a := range c.words[1:] {
				list = append(list, upstream{a, Evidence{File: c.file, Line: c.line}})
			}
		case "dynamic":
			dynamic = true
		}
	}
	if dynamic || len(list) == 0 {
		r.add(sites, Route{Kind: RouteForward, Reason: "variable", Source: at}, target{})
	}
	r.blocks++
	for _, u := range list {
		route := Route{Kind: RouteForward, Source: u.at, block: r.blocks}
		kind := "http"
		if name == "php_fastcgi" {
			kind = "fastcgi"
		}
		t, ok := parseTarget(u.addr, kind)
		switch {
		case strings.ContainsAny(u.addr, "{}"):
			route.Reason, t = "variable", target{}
		case !ok:
			route.Reason, t = "target", target{}
		}
		r.add(sites, route, t)
	}
}

func (r *caddyReader) add(sites []Route, route Route, t target) {
	for _, s := range sites {
		if len(r.routes) >= maxRoutes {
			r.parser.note("too_large", route.Source.File)
			return
		}
		x := s
		x.Kind, x.Reason, x.Source, x.block = route.Kind, route.Reason, route.Source, route.block
		x.Domain, x.Path = clean(x.Domain, 253), clean(caddyPath(x.Path), 120)
		x.target, x.Target = t, t.show()
		r.routes = append(r.routes, x)
	}
}
