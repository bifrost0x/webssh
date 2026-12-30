package servicemap

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func labelled(c *container, kv ...string) *container {
	for i := 0; i < len(kv); i += 2 {
		c.labels[kv[i]] = kv[i+1]
	}
	c.Ports = map[string][]binding{"80/tcp": nil}
	return c
}

func started(image string, options ...string) *container {
	c := box("1", image, "n", "n=10.1.0.2")
	for _, o := range options {
		c.Options = append(c.Options, &o)
	}
	return c
}

// evaluate reads the first container as the web server and returns the
// entries as lines and the codes of the findings.
func evaluate(kind string, s *section, c ...*container) (*builder, string, string) {
	w := newWorld(engineFacts{status: StatusOK, containers: c}, []listener{{proto: "tcp", addr: netip.IPv4Unspecified(), any: true, port: 443, program: "nginx"}},
		StatusOK, []address{{"docker0", netip.MustParsePrefix("172.17.0.1/16")}}, StatusOK, nil)
	b := &builder{m: &Map{}, w: w, work: work()}
	n := w.nodes[c[0].nodeID()]
	n.Proxy = kind
	w.add(n)
	b.read(webserver{kind: kind, node: n.ID, space: w.space[c[0].ID], own: c[0]}, s)
	b.ports()
	for _, id := range w.order {
		b.m.Nodes = append(b.m.Nodes, w.nodes[id])
	}
	b.checks()
	var lines, codes []string
	for _, r := range b.m.Routes {
		end := w.nodes[r.To].Name
		if end == "" {
			end = "!" + r.Reason
		}
		lines = append(lines, r.Domain+r.Path+" "+end)
	}
	for _, f := range b.m.Findings {
		codes = append(codes, f.Code)
	}
	return b, strings.Join(lines, "\n"), strings.Join(codes, " ")
}

func TestCompeting(t *testing.T) {
	const host = "Host(`x.test`)"
	router := func(name, rule string, more ...string) []string {
		return append([]string{"traefik.enable", "true", "traefik.http.routers." + name + ".rule", rule}, more...)
	}
	app := func() *container { return box("2", "app", "n", "n=10.1.0.3") }
	other := func() *container { return box("3", "other", "n", "n=10.1.0.4") }
	web := []string{"--providers.docker=true", "--entrypoints.web.address=:80"}
	compose := []string{"com.docker.compose.project", "p", "com.docker.compose.service", "app"}
	left := func() *container {
		c := labelled(box("3", "p-app-run-1", "n", "n="), append(router("a", host), compose...)...)
		c.State = "exited"
		return c
	}
	sick := app()
	sick.Health = "unhealthy"
	sickLabelled := labelled(app(), router("a", host)...)
	sickLabelled.Health = "unhealthy"
	main := func(s string) *section { return conf(file{"/etc/nginx/nginx.conf", "http {" + s + "}"}) }
	both := router("a", host, "traefik.http.routers.a.entrypoints", "web", "traefik.http.routers.as.rule", host,
		"traefik.http.routers.as.entrypoints", "websecure", "traefik.http.routers.as.tls", "true")
	for _, tc := range []struct {
		name, kind  string
		s           *section
		c           []*container
		want, codes string
	}{
		{"one path and everything below it", "nginx", main("server { server_name x.test; location = / { proxy_pass http://other; } location / { proxy_pass http://app; } }"),
			[]*container{started("nginx"), app(), other()}, "x.test= / other\nx.test/ app", ""},
		{"two servers of one name", "nginx", main("server { server_name x.test; location / { proxy_pass http://other; } } server { server_name x.test; location / { proxy_pass http://app; } }"),
			[]*container{started("nginx"), app(), other()}, "x.test/ !competing\nx.test/ !competing", "competing competing"},
		{"files behind a handled program", "caddy", conf(file{caddyMain, "x.test {\n handle {\n  reverse_proxy app:80\n }\n file_server\n}"}),
			[]*container{started("caddy"), app()}, "x.test/ app\nx.test/ !", ""},
		{"a single path of Caddy", "caddy", conf(file{caddyMain, "x.test {\n reverse_proxy / other:80\n reverse_proxy app:80\n}"}),
			[]*container{started("caddy"), app(), other()}, "x.test= / other\nx.test/ app", ""},
		{"a single path of Traefik", "traefik", conf(), []*container{started("traefik", web...), labelled(app(), router("a", host)...), labelled(other(), router("b", host+" && Path(`/`)")...)},
			"x.test/ app\nx.test= / other", ""},
		{"two containers claim a domain", "traefik", conf(), []*container{started("traefik", web...), labelled(app(), router("a", host)...), labelled(other(), router("b", host)...)},
			"x.test/ !competing\nx.test/ !competing", "competing competing"},
		{"entry points whose ports were not read", "traefik", conf(file{"/etc/traefik/traefik.toml", "[entryPoints]"}), []*container{started("traefik"), labelled(app(), both...)},
			"x.test/ !static\nx.test/ !static", ""},
		{"an ended copy of a service", "traefik", conf(), []*container{started("traefik", web...), labelled(app(), append(router("a", host), compose...)...), left()},
			"x.test/ app", ""},
		{"an unhealthy container Traefik knows", "traefik", conf(), []*container{started("traefik", web...), sickLabelled}, "x.test/ app", "target_left_out unhealthy"},
		{"an unhealthy container a file names", "traefik", conf(file{"/etc/traefik/dyn.yml", "http:\n  routers:\n    a:\n      rule: Host(`x.test`)\n      service: a\n  services:\n    a:\n      loadBalancer:\n        servers:\n          - url: http://app:80\n"}),
			[]*container{started("traefik", "--providers.file.filename=/etc/traefik/dyn.yml"), sick}, "x.test/ app", "unhealthy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, got, codes := evaluate(tc.kind, tc.s, tc.c...); got != tc.want || codes != tc.codes {
				t.Errorf("got\n%s\n%s\nwant\n%s\n%s", got, codes, tc.want, tc.codes)
			}
		})
	}
}

// A certificate is only asked for where this web server itself answers.
func TestCertificateListener(t *testing.T) {
	tls := func() *section {
		return conf(file{"/etc/nginx/nginx.conf", "http { server { listen 443 ssl; server_name x.test; location / { proxy_pass http://app; } } }"})
	}
	inner := box("1", "web", "n", "n=10.1.0.2")
	b, _, _ := evaluate("nginx", tls(), inner)
	if jobs, left := b.m.certJobs(); len(jobs) != 0 || left != 1 {
		t.Errorf("a web server without a published port asked at the host: %+v", jobs)
	}
	b, _, _ = evaluate("nginx", tls(), publish(box("1", "web", "n", "n=10.1.0.2"), "0.0.0.0", "8443", "443"))
	if jobs, _ := b.m.certJobs(); len(jobs) != 1 || jobs[0].addr.Port() != 8443 {
		t.Errorf("published %+v", jobs)
	}
	b, _, _ = evaluate("nginx", tls(), box("1", "web", "host"))
	if jobs, _ := b.m.certJobs(); len(jobs) != 1 || jobs[0].addr.Port() != 443 {
		t.Errorf("network of the host %+v", jobs)
	}
	b, _, _ = evaluate("caddy", conf(file{caddyMain, "x.test {\n reverse_proxy app:1\n}"}), box("1", "web", "host"))
	if jobs, _ := b.m.certJobs(); len(jobs) != 0 {
		t.Errorf("another program holds the port: %+v", jobs)
	}
	vpn := publish(box("4", "vpn", "n", "n=10.1.0.9"), "0.0.0.0", "9443", "443")
	b, _, _ = evaluate("nginx", tls(), box("1", "web", "container:"+id("4")), vpn)
	if jobs, _ := b.m.certJobs(); len(jobs) != 1 || jobs[0].addr.Port() != 9443 {
		t.Errorf("network of another container %+v", jobs)
	}
}

func TestNetworkOwner(t *testing.T) {
	b, _, _ := evaluate("nginx", conf(), box("4", "vpn", "n", "n=10.1.0.9"), box("5", "torrent", "container:"+id("4")))
	if n := b.w.nodes["c:"+id("5")[:12]]; n.NetOf != "c:"+id("4")[:12] {
		t.Errorf("member %+v", n)
	}
	if n := b.w.nodes["c:"+id("4")[:12]]; n.NetOf != "" || len(n.Shares) != 1 {
		t.Errorf("owner %+v", n)
	}
}

// Whatever a pattern stands for and nobody read is a gap.
func TestUnreadIncludes(t *testing.T) {
	s := conf(file{"/etc/nginx/nginx.conf", "http { include sites-enabled/*; include conf.d/*.conf; include ssl/*.conf; include more.d/*.conf; }"},
		file{"/etc/nginx/conf.d/ok.conf", "server { server_name a.test; location / { proxy_pass http://a:1; } }"})
	s.roots = []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"}
	s.left = []string{"/etc/nginx/sites-enabled/link", "/etc/nginx/conf.d/secret.conf", "/etc/nginx/conf.d/old.bak", "/etc/nginx/ssl/"}
	r := readNginx("p", s, false, work())
	var at []string
	for _, n := range r.notes {
		at = append(at, n.Code+" "+n.At)
	}
	want := []string{"include /etc/nginx/conf.d/secret.conf", "include /etc/nginx/more.d/*.conf", "include /etc/nginx/sites-enabled/link", "include /etc/nginx/ssl/"}
	if !slices.Equal(at, want) || len(r.routes) != 1 {
		t.Errorf("%q\nwant\n%q", at, want)
	}
	c := conf(file{caddyMain, "import sites/*\n"})
	c.left = []string{"/etc/caddy/sites/link"}
	if got := readCaddy("p", c, work()); noteCodes(got.notes) != "include" {
		t.Errorf("caddy %+v", got.notes)
	}
}

// What the program did not send never looks like a complete map.
func TestGapsAreNamed(t *testing.T) {
	const head = "@webssh-map 1\n@begin addresses\n@end addresses ok\n@begin ports\n@end ports ok\n"
	id := strings.Repeat("a", 64)
	traefik := func(options, config string) string {
		return head + "@begin docker\n|{\"id\":\"" + id + "\",\"name\":\"/t\",\"image\":\"traefik\",\"state\":\"running\",\"options\":[" + options + "null]}\n@count 1\n|=" + id + " running \n@end docker ok\n" + config + "@end map ok\n"
	}
	for name, report := range map[string]string{
		"a linked directory": head + "@begin docker\n@end docker absent\n@begin programs\n|nginx\n@end programs ok\n@begin config nginx host\n@root /etc/nginx\n@file /etc/nginx/nginx.conf\n|http { include conf.d/*.conf; }\n@eof\n" +
			"@left /etc/nginx/conf.d\n@end config nginx host ok\n@end map ok\n",
		"a main file named apart":     traefik(`"--configfile",`, ""),
		"a directory named apart":     traefik(`"--providers.file.directory",`, ""),
		"options in another spelling": traefik("", ""),
		"a main file behind a link":   traefik("", "@begin config traefik "+id+"\n@root /etc/traefik\n@left /etc/traefik/traefik.yml\n@end config traefik "+id+" ok\n"),
	} {
		m, ok := Build(t.Context(), report, testTime)
		if !ok || m.Complete || m.Unstable {
			t.Errorf("%s: %v %+v", name, ok, m)
		}
	}
}

func TestLongDescriptionIsNoChange(t *testing.T) {
	e := parseEngine(&section{status: StatusOK, count: 1, skipped: true, lines: []string{"=" + strings.Repeat("a", 64) + " running x"}})
	if e.unstable || e.status != StatusTruncated {
		t.Errorf("%+v", e)
	}
}

func TestAccountsInTargets(t *testing.T) {
	for in, want := range map[string]string{
		"http://user:123/ss@host:80": "", "http://user:pw@host:80": "host:80",
		"http://app:80/@vite/x": "app:80", "http://app/a/@b": "app:80", "https://unpkg.com/react@18/": "unpkg.com:443",
	} {
		got, ok := parseTarget(in, "http")
		if ok != (want != "") || ok && got.show() != want {
			t.Errorf("%s: %v %s", in, ok, got.show())
		}
	}
}

// A refused directory beside the start options says nothing about them.
func TestTraefikRefusedNeighbour(t *testing.T) {
	option := "--providers.docker"
	c := &container{Options: []*string{&option}}
	if s := readStatic(c, nil, []string{"/etc/traefik/letsencrypt"}); s.unknown != "" || !s.docker {
		t.Errorf("neighbour %+v", s)
	}
	if s := readStatic(c, nil, []string{"/etc/traefik"}); s.unknown == "" {
		t.Errorf("own directory %+v", s)
	}
}

// One container ended and another began between the two listings.
func TestSwappedContainersAreAChange(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	e := parseEngine(&section{status: StatusOK, count: 1, lines: []string{`{"id":"` + a + `","name":"/x","state":"running","started":"s"}`, "=" + b + " running s"}})
	if !e.unstable {
		t.Error("not marked")
	}
}

// A proxy of the engine is no database, and a job that has to finish is
// told apart from a service that was stopped.
func TestEngineProxyAndJobs(t *testing.T) {
	c := &container{ID: strings.Repeat("a", 64), Name: "proxy", Image: "tecnativa/docker-socket-proxy:0.3", State: "running"}
	c.forwards = []Bind{{HostPort: 2375, Port: 2375, Protocol: "tcp", Everyone: true}}
	b := &builder{m: &Map{}, w: &world{nodes: map[string]Node{}, engine: engineFacts{containers: []*container{c}}}}
	b.checks()
	if len(b.m.Findings) != 1 || b.m.Findings[0].Code != "engine_open" || b.m.Findings[0].Port != 2375 {
		t.Errorf("findings %+v", b.m.Findings)
	}
	service := func(id, name, state, depends string) string {
		return `|{"id":"` + strings.Repeat(id, 64) + `","name":"/` + name + `","state":"` + state + `","labels":[["com.docker.compose.project","p"],["com.docker.compose.service","` + name + `"],["com.docker.compose.depends_on","` + depends + `"],null]}` + "\n"
	}
	report := mapMarker + "\n@begin docker\n" + service("a", "app", "running", "job:service_completed_successfully:false,db:service_healthy:false") +
		service("b", "job", "exited", "") + service("c", "db", "exited", "") + "@count 3\n@end docker ok\n@end map ok\n"
	m, ok := Build(t.Context(), report, testTime)
	if !ok || len(m.Links) != 2 {
		t.Fatalf("%v %+v", ok, m)
	}
	for _, l := range m.Links {
		if l.Once != strings.Contains(l.To, "bbb") {
			t.Errorf("link %+v", l)
		}
	}
}
