package servicemap

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A few lines of a hostile server must not keep WebSSH busy: every case
// ends within a moment and names that something is missing.
func TestHostileInput(t *testing.T) {
	many := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, strings.ReplaceAll(format, "#", "%[1]d"), i)
		}
		return b.String()
	}
	nginx := func(files ...file) func(*budget) []Note {
		return func(w *budget) []Note { return readNginx("p", conf(files...), false, w).notes }
	}
	caddy := func(files ...file) func(*budget) []Note {
		return func(w *budget) []Note { return readCaddy("p", conf(files...), w).notes }
	}
	const root = "/etc/nginx/nginx.conf"
	chain := "(s0) {\n reverse_proxy x:1\n}\n"
	for i := 1; i < 12; i++ {
		chain += fmt.Sprintf("(s%d) {\n%s}\n", i, strings.Repeat(fmt.Sprintf(" import s%d\n", i-1), 30))
	}
	for _, tc := range []struct {
		name string
		run  func(*budget) []Note
	}{
		{"nginx includes a large file often", nginx(file{root, "http {" + strings.Repeat("include a;", 20000) + "}"}, file{"/etc/nginx/a", "set $x " + strings.Repeat("b", 250000) + ";"})},
		{"nginx includes fan out", nginx(file{root, "http {" + strings.Repeat("include a;", 100) + "}"}, file{"/etc/nginx/a", strings.Repeat("include b;", 100)}, file{"/etc/nginx/b", strings.Repeat("include c;", 100)}, file{"/etc/nginx/c", "a b;"})},
		{"nginx names every location again", nginx(file{root, "http { server { server_name a.test; location @x {" + strings.Repeat("a b;", 20000) + "} " + strings.Repeat("location /a { try_files $uri @x; }", 9000) + "} }"})},
		{"nginx servers with many addresses", nginx(file{root, "http { server { " + many(20000, "listen #;") + many(5000, "server_name a#.test;") + "location / { proxy_pass http://a; } } }"})},
		{"caddy imports fan out", caddy(file{caddyMain, chain + "a.test {\n import s11\n}\n"})},
		{"caddy imports itself", caddy(file{caddyMain, "(a) {\n" + strings.Repeat(" import a\n", 200) + "}\na.test {\n import a\n}\n"})},
		{"caddy fills in long values", caddy(file{caddyMain, "(a) {\n x " + strings.Repeat("{args[0]}", 20000) + "\n}\na.test {\n" + strings.Repeat(" import a "+strings.Repeat("y", 1000)+"\n", 200) + "}\n"})},
		{"caddy sites times matchers", caddy(file{caddyMain, many(20000, "a#.test,") + " {\n @x {\n  host " + many(20000, "b#.test ") + "\n }\n" + strings.Repeat(" reverse_proxy @x a:1\n", 2000) + "}\n"})},
		{"caddy hosts times paths", caddy(file{caddyMain, ":80 {\n @x {\n  host " + many(10000, "h# ") + "\n  path " + many(10000, "/# ") + "\n }\n" + strings.Repeat(" reverse_proxy @x a:1\n", 300) + "}\n"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			notes := tc.run(work())
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("took %v", took)
			}
			if len(notes) == 0 {
				t.Error("no gap named")
			}
			if codes := noteCodes(notes); !strings.Contains(codes, "too_large") && !strings.Contains(codes, "include_loop") {
				t.Errorf("notes %s", codes)
			}
		})
	}
}

// A variable that doubles itself has no value the map could show.
func TestVariablesStaySmall(t *testing.T) {
	text := "set $a0 http://app;"
	for i := 1; i < 60; i++ {
		text += fmt.Sprintf("set $a%d $a%d$a%d;", i, i-1, i-1)
	}
	r := readNginx("p", conf(file{"/etc/nginx/nginx.conf", "http { server { server_name a.test; " + text + " location / { proxy_pass $a59; } } }"}), false, work())
	if got := routeLines(r.routes); got != "a.test/ forward  variable" {
		t.Errorf("%.200s", got)
	}
}

func TestManyPorts(t *testing.T) {
	s := &section{status: StatusOK}
	for i := range 60000 {
		s.lines = append(s.lines, fmt.Sprintf("tcp %08X:%04X", 1+i/60000, 1+i))
	}
	if got, status := parsePorts(s); len(got) != maxListeners || status != StatusTruncated {
		t.Errorf("%d %s", len(got), status)
	}
}

// The whole evaluation ends with its deadline, whatever the report holds.
func TestBuildKeepsItsDeadline(t *testing.T) {
	var servers strings.Builder
	for i := range 900 {
		fmt.Fprintf(&servers, "server { server_name x.test;%s location / { proxy_pass http://a%d; } } ", strings.Repeat(fmt.Sprintf(" listen %d;", 1000+i), 60), i)
	}
	report := "@webssh-map 1\n@begin programs\n|nginx\n|caddy\n@end programs ok\n" +
		"@begin config nginx host\n@root /etc/nginx\n@file /etc/nginx/nginx.conf\n|http { " + servers.String() + "\n@eof\n@file /etc/nginx/x\n|" + strings.Repeat("a b;", 40000) + "\n@eof\n@end config nginx host ok\n" +
		"@begin config caddy host\n@file /etc/caddy/Caddyfile\n|(a) {\n" + strings.Repeat("| import a\n", 9000) + "|}\n|a.test {\n| import a\n|}\n@eof\n@end config caddy host ok\n@end map ok\n"
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Microsecond)
	defer cancel()
	start := time.Now()
	if _, ok := Build(ctx, report, testTime); ok {
		t.Error("a map after the deadline")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v", took)
	}
}

// Comparing entries is work too: what is left out is named.
func TestCompareHasABudget(t *testing.T) {
	c := box("1", "web", "n", "n=10.1.0.2")
	w := newWorld(engineFacts{status: StatusOK, containers: []*container{c}}, nil, StatusOK, nil, StatusOK, nil)
	b := &builder{m: &Map{Sources: []Source{{Status: StatusOK}}}, w: w, work: work()}
	for i := range maxRoutes {
		r := Route{Proxy: c.nodeID(), Kind: RouteForward, Domain: "x.test", Path: "/"}
		for j := range maxListen {
			r.listen = append(r.listen, itoa(i)+":"+itoa(j))
		}
		b.m.Routes = append(b.m.Routes, r)
	}
	start := time.Now()
	if b.compete(c.nodeID()) {
		t.Error("everything compared")
	}
	b.cut(0)
	if took := time.Since(start); took > 5*time.Second || b.m.Sources[0].Status != StatusPartial {
		t.Errorf("%v %+v", took, b.m.Sources[0])
	}
}

// Whoever closes the dialog or the session ends the evaluation.
func TestBuildEndsWithItsCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok := Build(ctx, "@webssh-map 1\n@end map ok\n", testTime); ok {
		t.Error("a map after the end")
	}
	w := newBudget(ctx)
	steps := 0
	for w.spend(1) {
		steps++
	}
	if steps > 1<<14 {
		t.Errorf("%d steps after the end", steps)
	}
}

// Each of these reports held a core for seconds after the deadline.
func TestBuildBoundsEveryLoop(t *testing.T) {
	id := func(i int) string { return fmt.Sprintf("%064x", i) }
	report := func(body string) string {
		return "@webssh-map 1\n@begin addresses\n@end addresses ok\n" + body + "@end map ok\n"
	}
	networks := func() string {
		var list strings.Builder
		for i := range 6000 {
			fmt.Fprintf(&list, `{"name":"n%d","ip":"10.0.0.1"},`, i)
		}
		var b strings.Builder
		b.WriteString("@begin ports\n@end ports ok\n@begin docker\n")
		for i := range 14 {
			fmt.Fprintf(&b, `|{"id":"%s","name":"/c%d","image":"caddy","state":"running","networks":[%snull]}`+"\n", id(i), i, list.String())
		}
		b.WriteString("@count 14\n@end docker ok\n@begin config caddy " + id(0) + "\n@root /etc/caddy\n@file /etc/caddy/Caddyfile\n")
		for i := range 20 {
			fmt.Fprintf(&b, "|a%d.test {\n| reverse_proxy 10.0.0.1:80\n|}\n", i)
		}
		return b.String() + "@eof\n@end config caddy " + id(0) + " ok\n"
	}
	left := func() string {
		var b strings.Builder
		b.WriteString("@begin ports\n@end ports ok\n@begin programs\n|nginx\n@end programs ok\n@begin config nginx host\n@root /etc/nginx\n@file /etc/nginx/nginx.conf\n|http {\n")
		for i := range 2000 {
			fmt.Fprintf(&b, "|include x%d/*;\n", i)
		}
		b.WriteString("|}\n@eof\n")
		for i := range 100000 {
			fmt.Fprintf(&b, "@left /etc/nginx/%d\n", i)
		}
		return b.String() + "@end config nginx host ok\n"
	}
	forwards := func() string {
		var binds, b strings.Builder
		for i := range 6500 {
			fmt.Fprintf(&binds, `{"HostIp":"10.%d.%d.1","HostPort":"80"},`, i>>8, i&255)
		}
		b.WriteString("@begin ports\n")
		for i := range 2000 {
			fmt.Fprintf(&b, "|ss tcp LISTEN 0 1 127.1.%d.%d:80 0.0.0.0:*\n", i>>8, i&255)
		}
		b.WriteString("@end ports ok\n@begin docker\n")
		for i := range 12 {
			fmt.Fprintf(&b, `|{"id":"%s","name":"/c%d","image":"a","state":"running","ports":{"80/tcp":[%s]}}`+"\n", id(i), i, strings.TrimSuffix(binds.String(), ","))
		}
		return b.String() + "@count 12\n@end docker ok\n"
	}
	services := func() string {
		var b strings.Builder
		b.WriteString("@begin ports\n@end ports ok\n@begin programs\n|traefik\n@end programs ok\n@begin config traefik host\n@root /etc/traefik\n@file /etc/traefik/traefik.yml\n" +
			"|providers:\n|  file:\n|    filename: /etc/traefik/d.yml\n@eof\n@file /etc/traefik/d.yml\n|http:\n|  routers:\n")
		for i := range 6000 {
			fmt.Fprintf(&b, "|    r%d:\n|      rule: Host(`a%d.test`)\n|      service: s\n", i, i)
		}
		b.WriteString("|  services:\n|    s:\n|      loadBalancer:\n|        servers:\n")
		for i := range 6000 {
			fmt.Fprintf(&b, "|          - url: http://h%d:1\n", i)
		}
		return b.String() + "@eof\n@end config traefik host ok\n"
	}
	for name, body := range map[string]string{"networks": networks(), "names left out": left(), "forwarded ports": forwards(), "service addresses": services()} {
		t.Run(name, func(t *testing.T) {
			// A loop without a bound is slow every time, a busy machine is not.
			var m *Map
			var ok bool
			took := time.Hour
			for range 3 {
				start := time.Now()
				m, ok = Build(t.Context(), report(body), testTime)
				if took = min(took, time.Since(start)); !ok || took <= 2*time.Second {
					break
				}
			}
			if !ok || took > 2*time.Second {
				t.Fatalf("%v after %v", ok, took)
			}
			if (name == "names left out" || name == "service addresses") && m.Complete {
				t.Error("what was left out is not named")
			}
		})
	}
}

// A large but ordinary Nginx Proxy Manager is read in full.
func TestManyProxyHosts(t *testing.T) {
	s := &section{status: StatusOK, roots: []string{"/data/nginx"}}
	for i := range 380 {
		n := itoa(i + 1)
		s.files = append(s.files, file{"/data/nginx/proxy_host/" + n + ".conf", "server {\n set $forward_scheme http;\n set $server \"app\";\n set $port 80;\n listen 80;\n listen 443 ssl;\n server_name a" + n + ".test;\n" +
			strings.Repeat(" include conf.d/include/block-exploits.conf;\n", 9) + " location / {\n include conf.d/include/proxy.conf;\n }\n}\n"})
	}
	if r := readNPM("p", s, work()); len(r.routes) != 380 || strings.Contains(noteCodes(r.notes), "too_large") {
		t.Errorf("%d routes, %v", len(r.routes), r.notes)
	}
}
