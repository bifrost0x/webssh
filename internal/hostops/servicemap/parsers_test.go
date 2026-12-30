package servicemap

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// conf is a section whose directories were all listed.
func conf(files ...file) *section {
	return &section{status: StatusOK, roots: []string{"/"}, files: files}
}

func work() *budget { return newBudget(context.Background()) }

// lines renders routes without a map: domain, path, kind, target, reason.
func routeLines(routes []Route) string {
	var out []string
	for _, r := range routes {
		s := fmt.Sprintf("%s%s %s %s", r.Domain, r.Path, r.Kind, r.Target)
		if r.Reason != "" {
			s += " " + r.Reason
		}
		if r.TLS {
			s += " tls"
		}
		if r.Conditional {
			s += " if"
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func noteCodes(notes []Note) string {
	var out []string
	for _, n := range notes {
		out = append(out, n.Code)
	}
	return strings.Join(out, " ")
}

func TestNginx(t *testing.T) {
	for _, tc := range []struct{ name, conf, want, notes string }{
		{"quotes, comments and braces in patterns", `
server { # one line } {
  listen 443 ssl; server_name "a.test" b.test;
  location ~ "^/x{2,}\.php$" { fastcgi_pass unix:/run/php.sock; }
  location / { proxy_pass 'http://app:3000/base/'; }
}`, "a.test~ ^/x{2,}\\.php$ forward /run/php.sock tls\nb.test~ ^/x{2,}\\.php$ forward /run/php.sock tls\na.test/ forward app:3000 tls\nb.test/ forward app:3000 tls", ""},
		{"variables", `
server { server_name a.test; set $up http://app:81; set $port 82;
  location / { proxy_pass $up; }
  location /b { proxy_pass http://app:$port$request_uri; }
  location /c { proxy_pass http://$unknown; }
  location /d { if ($x) { set $port 99; } proxy_pass http://app:$port; }
}`, "a.test/ forward app:81\na.test/b forward app:82\na.test/c forward  variable\na.test/d forward  variable", ""},
		{"upstream members share the load", `
upstream pool { least_conn; server one:81 weight=2; server two:82 backup; server three:83 down; server unix:/run/a.sock; }
server { server_name a.test; location / { proxy_pass http://pool; } }`,
			"a.test/ forward one:81\na.test/ forward two:82\na.test/ forward /run/a.sock", ""},
		{"jump target of try_files", `
server { server_name a.test; root /srv/www;
  location / { try_files $uri @app; }
  location @app { proxy_pass http://app:9; }
}`, "a.test/ forward app:9", ""},
		{"jump target of the server", `
server { server_name a.test; root /srv/www; try_files $uri/index.html $uri @app; location @app { proxy_pass http://app:9; } }`, "a.test/ forward app:9", ""},
		{"a single path is not everything below it", `
server { server_name a.test; location = / { proxy_pass http://one:1; } location / { proxy_pass http://two:2; } }`, "a.test= / forward one:1\na.test/ forward two:2", ""},
		{"a redirect beside a served domain is left out", `
server { listen 80; server_name a.test; return 301 https://$host$request_uri; }
server { listen 443 ssl; server_name a.test; location / { proxy_pass http://app; } }
server { listen 80; server_name old.test; return 301 https://a.test; }`, "a.test/ forward app:80 tls\nold.test/ redirect ", ""},
		{"conditions are marked", `
server { server_name a.test; location / { if ($m) { proxy_pass http://b:1; } proxy_pass http://a:1; } }`,
			"a.test/ forward b:1 if\na.test/ forward a:1", ""},
		{"certificate challenges are no route", `
server { server_name a.test; location ^~ /.well-known/acme-challenge/ { proxy_pass http://acme:80; } location / { proxy_pass http://a:1; } }`, "a.test/ forward a:1", ""},
		{"a broken file is not read at all", "server { server_name a.test; location / { proxy_pass http://a:1; }", "", "syntax"},
		{"a missing file is named", "include /srv/more.conf; include mime.types;", "", "include"},
		{"code of a module is named", "server { server_name a.test; access_by_lua_block { if x then return \"}\" end } location / { proxy_pass http://a:1; } }", "a.test/ forward a:1", "script"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := readNginx("p", conf(file{"/etc/nginx/nginx.conf", "http { include conf.d/*.conf; }"}, file{"/etc/nginx/conf.d/a.conf", tc.conf}), false, work())
			if got := routeLines(r.routes); got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
			if got := noteCodes(r.notes); got != tc.notes {
				t.Errorf("notes %q, want %q", got, tc.notes)
			}
		})
	}
}

func TestNginxMainFile(t *testing.T) {
	files := []file{{"/etc/nginx/conf.d/a.conf", "server { server_name a.test; location / { proxy_pass http://a:1; } }"}}
	if r := readNginx("p", conf(files...), true, work()); len(r.routes) != 1 || len(r.notes) != 0 {
		t.Errorf("official image %+v", r)
	}
	if r := readNginx("p", conf(files...), false, work()); noteCodes(r.notes) != "main_file" {
		t.Errorf("own image %+v", r.notes)
	}
	loop := []file{{"/etc/nginx/nginx.conf", "include nginx.conf;"}}
	if r := readNginx("p", conf(loop...), false, work()); noteCodes(r.notes) != "include_loop" {
		t.Errorf("loop %+v", r.notes)
	}
}

func TestCaddy(t *testing.T) {
	for _, tc := range []struct{ name, conf, want, notes string }{
		{"one site without braces", "a.test\nreverse_proxy app:9000", "a.test/ forward app:9000 tls", ""},
		{"several addresses, ports and plain HTTP", "http://a.test, b.test:8443 {\n reverse_proxy app:1 app:2\n}\n:80 {\n respond hi\n}",
			"a.test/ forward app:1\nb.test/ forward app:1 tls\na.test/ forward app:2\nb.test/ forward app:2 tls", ""},
		{"matchers", "*.a.test {\n @x host x.a.test\n handle @x {\n  reverse_proxy x:1\n }\n @y {\n  host y.a.test\n  method GET\n }\n reverse_proxy @y y:1\n reverse_proxy /api/* api:1\n}",
			"x.a.test/ forward x:1 tls\ny.a.test/ forward y:1 tls if\n*.a.test/api/* forward api:1 tls", ""},
		{"snippets with arguments", "(up) {\n reverse_proxy {args[0]}:80\n}\na.test {\n import up one\n}", "a.test/ forward one:80 tls", ""},
		{"values from the environment stay open", "{$DOMAIN} {\n reverse_proxy a:1\n}\nb.test {\n reverse_proxy {$APP}\n}", "b.test/ forward  variable tls", "variable"},
		{"upstreams in a block", "a.test {\n reverse_proxy {\n  to https://one h2c://two:9\n  header_up Host {host}\n }\n}", "a.test/ forward one:443 tls\na.test/ forward two:9 tls", ""},
		{"files beside PHP are no second target", "a.test {\n root * /srv\n php_fastcgi app:9000\n file_server\n}", "a.test/ forward app:9000 tls", ""},
		{"matched files keep their entry", "a.test {\n @s path /static/* /robots.txt\n file_server @s\n reverse_proxy app:1\n}",
			"a.test/static/* static  tls\na.test= /robots.txt static  tls\na.test/ forward app:1 tls", ""},
		{"a snippet that leads back to itself", "(a) {\n import a\n import a\n reverse_proxy x:1\n}\na.test {\n import a\n}", "a.test/ forward x:1 tls", "include_loop"},
		{"a broken file is not read at all", "a.test {\n reverse_proxy a:1", "", "syntax"},
		{"a missing import is named", "import sites/one\n", "", "include"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := readCaddy("p", conf(file{caddyMain, tc.conf}), work())
			if got := routeLines(r.routes); got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
			if got := noteCodes(r.notes); got != tc.notes {
				t.Errorf("notes %q, want %q", got, tc.notes)
			}
		})
	}
}

func TestRules(t *testing.T) {
	for rule, want := range map[string]string{
		"Host(`A.test`)": "[a.test][]false",
		"Host(`a.test`, `b.test`) && PathPrefix(`/x`)":        "[a.test b.test][/x]false",
		"Host(`a.test`) || (Host(`b.test`) && Method(`GET`))": "[a.test][]false;[b.test][]true",
		"Host(`a.test`) && !PathPrefix(`/x`)":                 "[a.test][]true",
		"HostRegexp(`^.+\\.a\\.test$`)":                       "[~ ^.+\\.a\\.test$][]false",
		"(Host(`a.test`) || Host(`b.test`)) && Path(`/y`)":    "[a.test][= /y]false;[b.test][= /y]false",
		"Host(`a.test`":                        "",
		"Host(`a.test`) Host(`b.test`)":        "",
		"HostSNI(`*`)":                         "",
		"":                                     "",
		"Host()":                               "",
		strings.Repeat("(", 100) + "Host(`a`)": "",
		strings.Repeat("Host(`a`)||", 200) + "Host(`a`)": "",
	} {
		m, ok := parseRule(rule)
		var got []string
		for _, x := range m {
			got = append(got, fmt.Sprintf("%v%v%v", x.hosts, x.paths, x.other))
		}
		if strings.Join(got, ";") != want || ok != (want != "") {
			t.Errorf("%.60q: %v %q, want %q", rule, ok, got, want)
		}
	}
}

func TestYAML(t *testing.T) {
	v, err := parseYAML("---\n# c\nHTTP:\n  routers:\n    a:\n      rule: \"Host(`a.test`)\" # c\n      entryPoints: [web, 'secure']\n      tls: {}\n  list:\n  - url: http://a:1 # c\n    weight: 1\n  - \"b: c\"\n  -\n    url: x\n  text: |\n    a: b\n      c\n  last: it's\n")
	if err != nil {
		t.Fatal(err)
	}
	h := v.get("http")
	if h.get("routers", "a", "rule").text != "Host(`a.test`)" || h.get("routers", "a", "rule").line != 6 || h.get("routers", "a", "entrypoints").list[1].text != "secure" {
		t.Errorf("routers %+v", h.get("routers", "a"))
	}
	if l := h.get("list").list; len(l) != 3 || l[0].get("url").text != "http://a:1" || l[0].get("weight").text != "1" || l[1].text != "b: c" || l[2].get("url").text != "x" {
		t.Errorf("list %+v", l)
	}
	if h.get("last").text != "it's" || h.get("missing", "deeper").text != "" {
		t.Error("scalars")
	}
	for _, bad := range []string{"a: &x 1", "a: *x", "a: !!str 1", "a: 1\na: 2", "a:\n    b: 1\n  c: 2", "a: [b, [c]]", "a: [b", "a: \"b", "a: 1\n---\nb: 2", "{{ if }}\na: 1", "just text", "a: 1\n   b: 2", "\ta: 1"} {
		if v, err := parseYAML(bad); err == nil {
			t.Errorf("%q read as %+v", bad, v)
		}
	}
}

func TestTraefikStatic(t *testing.T) {
	opt := func(o ...string) *container {
		c := &container{}
		for _, s := range o {
			c.Options = append(c.Options, &s)
		}
		return c
	}
	s := readStatic(opt("--providers.docker", "--providers.docker.exposedByDefault=false", "--entryPoints.web.address=:80", "--providers.redis"), nil, nil)
	if !s.docker || s.exposed || s.entry["web"] != ":80" || s.unknown != "" || len(s.others) != 1 {
		t.Errorf("options %+v", s)
	}
	env := "TRAEFIK_PROVIDERS_DOCKER"
	if s := readStatic(&container{EnvNames: []*string{&env}}, nil, nil); s.unknown != "environment" {
		t.Errorf("environment %+v", s)
	}
	// A file wins over the command line.
	s = readStatic(opt("--providers.docker"), []file{{"/etc/traefik/traefik.yml", "providers:\n  file:\n    directory: /x\n"}}, nil)
	if s.docker || s.fileDir != "/x" {
		t.Errorf("file %+v", s)
	}
	if s := readStatic(opt("--configFile=/x.yml"), nil, nil); s.unknown != "static_file" {
		t.Errorf("missing file %+v", s)
	}
}

func TestPorts(t *testing.T) {
	s := &section{status: StatusOK, lines: []string{
		`ss Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process`,
		`ss tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6),("nginx",pid=2,fd=6))`,
		`ss tcp LISTEN 0 4096 *:443 *:*`,
		`ss tcp LISTEN 0 128 [::1]:631 [::]:*`,
		`ss udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*`,
		`ss udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:*`,
		"tcp 0100007F:1F90", "tcp6 00000000000000000000000001000000:0050", "tcp6 00000000000000000000000000000000:01BB",
	}}
	got, status := parsePorts(s)
	var text []string
	for _, l := range got {
		text = append(text, fmt.Sprintf("%s %s %d %s %s", l.proto, l.address(), l.port, l.scope(), l.program))
	}
	if l, ok := parseSS(strings.Fields("tcp LISTEN 0 128 :::3000 :::*")); !ok || !l.covers(netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("older ss %+v", l)
	}
	want := "tcp 0.0.0.0 80 all nginx|tcp * 443 all |tcp ::1 631 local |udp 127.0.0.53 53 local |udp fe80::1 546 one |tcp 127.0.0.1 8080 local |tcp ::1 80 local "
	if status != StatusOK || strings.Join(text, "|") != want {
		t.Errorf("%s\n%s\nwant\n%s", status, strings.Join(text, "|"), want)
	}
	if _, status := parsePorts(&section{status: StatusOK, lines: []string{"ss tcp LISTEN nonsense"}}); status != StatusPartial {
		t.Errorf("unreadable line %s", status)
	}
}

func TestReport(t *testing.T) {
	r, ok := parseReport("Welcome!\n@webssh-map 1\n@begin host\n|uid=0\n|@end host ok\n@end host ok\n@begin ports\n|ss x\n")
	if !ok || r.complete || r.sections["host"].status != StatusOK || len(r.sections["host"].lines) != 2 || r.sections["ports"].status != StatusTruncated {
		t.Errorf("%+v", r)
	}
	if _, ok := parseReport("bash: eval: not found\n"); ok {
		t.Error("foreign output accepted")
	}
	r, _ = parseReport("@webssh-map 1\n@begin config nginx host\n@file /etc/a\n|x\n@eof\n@file ../b\n|y\n@eof\n@end config nginx host ok\n@end map ok\n@begin host\n|z\n@end host ok\n")
	if s := r.sections["config nginx host"]; len(s.files) != 1 || s.files[0].text != "x\n" || !r.complete || r.sections["host"] != nil {
		t.Errorf("%+v", r)
	}
}

func FuzzBuild(f *testing.F) {
	f.Add("a.test {\n reverse_proxy a:1\n}", "http { server { server_name a; location / { proxy_pass http://a; } } }", "a:\n - b: [c]\n", "Host(`a`)")
	f.Fuzz(func(_ *testing.T, caddy, nginx, yaml, rule string) {
		readCaddy("p", conf(file{caddyMain, caddy}, file{"/etc/caddy/x", nginx}), work())
		readNginx("p", conf(file{"/etc/nginx/nginx.conf", nginx}, file{"/etc/nginx/conf.d/a.conf", caddy}), true, work())
		readNPM("p", conf(file{"/data/nginx/proxy_host/1.conf", nginx}), work())
		_, _ = parseYAML(yaml)
		parseRule(rule)
		Build(context.Background(), "@webssh-map 1\n"+caddy+"\n"+yaml, testTime)
	})
}
