package servicemap

import (
	"net"
	"slices"
	"strings"
)

// nginxResult is what one nginx serves.
type nginxResult struct {
	routes []Route
	notes  []Note
	files  int
}

// readNginx reads an ordinary configuration. known says that the main
// file, when it is missing, is the one of the official image.
func readNginx(proxy string, s *section, known bool, work *budget) nginxResult {
	t := &nginxTree{files: fileMap(s.files), roots: s.roots, left: s.left, prefix: "/etc/nginx", work: work}
	if known {
		// What the official image itself holds there is only a welcome page.
		t.roots = append(slices.Clip(t.roots), "/etc/nginx/conf.d")
	}
	const root = "/etc/nginx/nginx.conf"
	if _, ok := t.files[root]; !ok {
		if !known {
			t.note("main_file", root)
		}
		t.files[root] = "http { include /etc/nginx/conf.d/*.conf; }"
	}
	for name := range t.files {
		if strings.HasPrefix(name, "/etc/nginx/templates/") {
			t.note("template", name)
		}
	}
	return t.result(proxy, root, len(s.files))
}

func fileMap(files []file) map[string]string {
	m := make(map[string]string, len(files)+4)
	for _, f := range files {
		m[f.path] = f.text
	}
	return m
}

func (t *nginxTree) result(proxy, root string, files int) nginxResult {
	r := &nginxReader{proxy: proxy, tree: t, upstreams: map[string][]directive{}}
	tree := t.load(root)
	for _, d := range tree {
		switch d.name {
		case "http":
			for _, u := range d.block {
				if u.name == "upstream" && len(u.args) == 1 {
					r.upstreams[strings.ToLower(u.args[0])] = u.block
				}
			}
			for _, s := range d.block {
				if s.name == "server" {
					r.server(s)
				}
			}
		case "stream":
			t.note("stream", d.file)
		}
	}
	slices.SortFunc(t.notes, func(a, b Note) int { return strings.Compare(a.Code+a.At, b.Code+b.At) })
	return nginxResult{routes: dropRedirects(r.routes), notes: t.notes, files: files}
}

type nginxReader struct {
	proxy     string
	tree      *nginxTree
	upstreams map[string][]directive
	routes    []Route
	blocks    int
	named     map[string]directive // the jump targets of the current server
	decided   bool                 // the current server says what "/" does
}

// site is what the routes of one server block share.
type site struct {
	domains []string
	listen  []string
	tls     bool
	tlsPort int
}

func (r *nginxReader) server(s directive) {
	st := site{}
	ssl := false
	for _, d := range s.block {
		switch d.name {
		case "server_name":
			for _, n := range d.args {
				if len(st.domains) >= maxRoutes {
					r.tree.note("too_large", d.file)
					break
				}
				st.domains = append(st.domains, strings.ToLower(n))
			}
		case "ssl":
			ssl = len(d.args) == 1 && d.args[0] == "on"
		case "listen":
			if len(d.args) == 0 {
				continue
			}
			addr, port, ok := listenAddress(d.args[0])
			if !ok {
				r.tree.note("listen", d.file)
				continue
			}
			if len(st.listen) >= maxListen {
				r.tree.note("too_large", d.file)
				continue
			}
			st.listen = append(st.listen, net.JoinHostPort(addr, itoa(port)))
			if slices.Contains(d.args[1:], "ssl") {
				st.tls, st.tlsPort = true, port
			}
		}
	}
	if len(st.listen) == 0 {
		st.listen = []string{net.JoinHostPort("", "80")}
	}
	if ssl && !st.tls {
		st.tls = true
		_, port, _ := net.SplitHostPort(st.listen[0])
		st.tlsPort = atoi(port)
	}
	if len(st.domains) == 0 {
		st.domains = []string{""}
	}
	v := vars{}.with(s.block)
	r.named, r.decided = map[string]directive{}, false
	for _, d := range s.block {
		if d.name == "location" && len(d.args) == 1 && strings.HasPrefix(d.args[0], "@") {
			r.named[d.args[0]] = d
		}
	}
	r.locations(st, s, v, "", false)
	if !r.decided && !r.fallback(st, s, v) {
		r.answer(st, s, "/")
	}
}

// fallback follows a try_files of the server itself, which decides about
// every request no location matches.
func (r *nginxReader) fallback(st site, s directive, v vars) bool {
	for _, d := range s.block {
		if d.name != "try_files" || len(d.args) < 2 {
			continue
		}
		jump, ok := r.named[d.args[len(d.args)-1]]
		if !ok {
			return false
		}
		before := len(r.routes)
		r.locations(st, directive{block: withoutTry(jump.block)}, v.with(jump.block), "/", false)
		return len(r.routes) > before
	}
	return false
}

func (s site) domain(i int) string {
	if s.domains[i] == "_" {
		return ""
	}
	return s.domains[i]
}

// forwards are the directives that hand a request to another program.
var forwards = map[string]string{"proxy_pass": "http", "grpc_pass": "grpc", "fastcgi_pass": "fastcgi", "uwsgi_pass": "uwsgi", "scgi_pass": "scgi"}

func (r *nginxReader) locations(st site, s directive, v vars, parent string, conditional bool) {
	if !r.tree.work.spend(1 + len(s.block) + len(v)) {
		r.tree.note("too_large", s.file)
		return
	}
	for _, d := range s.block {
		switch {
		case d.name == "location" && len(d.args) > 0:
			shown := locationPath(d.args)
			if strings.HasPrefix(d.args[0], "@") {
				continue // read where try_files jumps to it
			}
			if strings.HasPrefix(strings.TrimPrefix(shown, exact), "/.well-known/acme-challenge") {
				shown = "" // the challenge of a certificate
			}
			before := len(r.routes)
			r.locations(st, d, v.with(d.block), shown, conditional)
			if shown == "/" {
				r.decided = r.decided || len(r.routes) > before || r.answer(st, d, "/")
			}
		case d.name == "try_files" && parent != "" && len(d.args) > 1:
			if jump, ok := r.named[d.args[len(d.args)-1]]; ok {
				r.locations(st, directive{block: withoutTry(jump.block)}, v.with(jump.block), parent, conditional)
			}
		case d.name == "if":
			r.locations(st, d, v.with(d.block), parent, true)
		case forwards[d.name] != "" && len(d.args) == 1:
			if parent == "" {
				continue
			}
			r.forward(st, d, v, parent, conditional)
		case strings.HasSuffix(d.name, "_by_lua_block") || strings.HasSuffix(d.name, "_by_lua_file") || d.name == "js_content":
			r.tree.note("script", d.file)
		}
	}
}

// exact marks a path that stands for itself only and not for what is below.
const exact = "= "

// locationPath shows a location: a prefix as it is, a single path with
// "=", a pattern with "~".
func locationPath(args []string) string {
	switch {
	case len(args) == 1 && strings.HasPrefix(args[0], "=/"):
		return exact + args[0][1:]
	case len(args) == 1 || args[0] == "^~":
		return args[len(args)-1]
	case args[0] == "=":
		return exact + args[len(args)-1]
	}
	return "~ " + strings.Join(args[1:], " ")
}

func (r *nginxReader) forward(st site, d directive, v vars, shown string, conditional bool) {
	value, ok := expandVars(d.args[0], v)
	if !ok {
		r.add(st, Route{Kind: RouteForward, Path: shown, Conditional: conditional, Reason: "variable", Source: evidence(d)}, target{})
		return
	}
	t, ok := parseTarget(value, forwards[d.name])
	if !ok {
		r.add(st, Route{Kind: RouteForward, Path: shown, Conditional: conditional, Reason: "target", Source: evidence(d)}, target{})
		return
	}
	servers, named := r.upstreams[strings.ToLower(t.host)]
	if !named || t.explicit {
		r.add(st, Route{Kind: RouteForward, Path: shown, Conditional: conditional, Source: evidence(d)}, t)
		return
	}
	if !r.tree.work.spend(1 + len(servers)) {
		r.tree.note("too_large", d.file)
		return
	}
	found := false
	r.blocks++
	for _, u := range servers {
		if u.name != "server" || len(u.args) == 0 || slices.Contains(u.args, "down") {
			continue
		}
		member, ok := parseTarget(u.args[0], "upstream")
		found = true
		route := Route{Kind: RouteForward, Path: shown, Conditional: conditional, Source: evidence(u), block: r.blocks}
		if !ok {
			route.Reason = "target"
		}
		r.add(st, route, member)
	}
	if !found {
		r.add(st, Route{Kind: RouteForward, Path: shown, Conditional: conditional, Reason: "target", Source: evidence(d)}, target{})
	}
}

// withoutTry drops further jumps, which could form a circle.
func withoutTry(block []directive) []directive {
	return slices.DeleteFunc(slices.Clone(block), func(d directive) bool { return d.name == "try_files" })
}

// answer adds the route of a block that answers by itself and reports
// whether the block decides what happens.
func (r *nginxReader) answer(st site, block directive, shown string) bool {
	for _, d := range block.block {
		switch d.name {
		case "return", "rewrite":
			if d.name == "return" && len(d.args) > 0 && (strings.HasPrefix(d.args[0], "3") || strings.Contains(d.args[0], "://")) {
				r.add(st, Route{Kind: RouteRedirect, Path: shown, Source: evidence(d)}, target{})
			}
			if d.name == "return" {
				return true
			}
		case "root", "alias":
			r.add(st, Route{Kind: RouteStatic, Path: shown, Source: evidence(d)}, target{})
			return true
		}
	}
	return false
}

func (r *nginxReader) add(st site, route Route, t target) {
	for i, domain := range st.domains {
		if len(r.routes) >= maxRoutes || !r.tree.work.spend(1) {
			r.tree.note("too_large", route.Source.File)
			return
		}
		x := route
		x.Proxy, x.Domain, x.Path = r.proxy, clean(st.domain(i), 253), clean(route.Path, 120)
		if domain == "" && x.Kind != RouteForward {
			continue // the welcome page and the refusal of unknown names
		}
		x.TLS, x.tlsPort, x.listen, x.target = st.tls, st.tlsPort, st.listen, t
		x.Target = t.show()
		r.routes = append(r.routes, x)
	}
}

func evidence(d directive) Evidence { return Evidence{File: d.file, Line: d.line} }

// listenAddress reads "80", "[::]:443", "127.0.0.1:8080" or "*:80".
func listenAddress(s string) (addr string, port int, ok bool) {
	if strings.HasPrefix(s, "unix:") {
		return "", 0, false
	}
	if n := atoi(s); n > 0 {
		return "", n, n <= 65535
	}
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		return strings.Trim(s, "[]"), 80, !strings.ContainsAny(s, "$ ")
	}
	if host == "*" || host == "0.0.0.0" {
		host = ""
	}
	n := atoi(p)
	return host, n, n > 0 && n <= 65535
}

// dropRedirects leaves out the redirect to HTTPS (and files behind it) of
// a domain the same web server also serves otherwise.
func dropRedirects(routes []Route) []Route {
	served := map[string]bool{}
	for _, r := range routes {
		if r.Kind != RouteRedirect {
			served[r.Domain] = true
		}
	}
	return slices.DeleteFunc(routes, func(r Route) bool { return r.Kind == RouteRedirect && served[r.Domain] })
}
