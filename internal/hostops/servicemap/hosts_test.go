package servicemap

import (
	"fmt"
	"math/rand/v2"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// host builds a report of the program for a server without the engine.
func host(programs, ports, sockets string, more ...string) string {
	quoted := func(s string) string {
		if s == "" {
			return ""
		}
		return "|" + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n|") + "\n"
	}
	return "@webssh-map 1\n@begin docker\n@end docker absent\n@begin addresses\n|lo 127.0.0.1/8\n@end addresses ok\n" +
		"@begin programs\n" + quoted(programs) + "@end programs ok\n@begin ports\n" + quoted(ports) + "@end ports ok\n" +
		"@begin sockets\n" + quoted(sockets) + "@end sockets ok\n" + strings.Join(more, "") + "@end map ok\n"
}

func built(t *testing.T, report string) (*Map, map[string]Node) {
	t.Helper()
	m, ok := Build(t.Context(), report, testTime)
	if !ok {
		t.Fatal("not a report")
	}
	nodes := map[string]Node{}
	for _, n := range m.Nodes {
		nodes[n.ID] = n
	}
	return m, nodes
}

// owners lists the ports with the block each belongs to.
func owners(m *Map) string {
	var out []string
	for _, p := range m.Ports {
		out = append(out, fmt.Sprintf("%d/%s=%s", p.Port, p.Protocol, p.Node))
	}
	return strings.Join(out, " ")
}

const service = " cgroup:/system.slice/"

// An account without rights sees no program behind the ports of others;
// the control group still names the service.
func TestPortsOfTheHost(t *testing.T) {
	const report = `ss tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/init.scope <->
ss udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* uid:991 ino:2 sk:2` + service + `systemd-resolved.service <->
ss tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* uid:991 ino:3 sk:3` + service + `systemd-resolved.service <->
ss tcp LISTEN 0 511 *:80 *:* ino:4 sk:4` + service + `apache2.service v6only:0 <->
ss tcp LISTEN 0 511 *:443 *:* ino:5 sk:5` + service + `apache2.service v6only:0 <->
ss tcp LISTEN 0 80 127.0.0.1:3306 0.0.0.0:* uid:114 ino:6 sk:6` + service + `mariadb.service <->
ss tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* uid:115 ino:7 sk:7` + service + `redis-server.service <->
ss udp UNCONN 0 0 127.0.0.1:323 0.0.0.0:* ino:9 sk:9` + service + `chrony.service <->
ss tcp LISTEN 0 4096 *:45876 *:* uid:999 ino:8 sk:8` + service + `metrics-agent.service v6only:0 <->`
	m, nodes := built(t, host("apache2", report, ""))
	want := "22/tcp=unknown 53/tcp=u:systemd-resolved 53/udp=u:systemd-resolved 80/tcp=w:apache2 323/udp= 443/tcp=w:apache2 3306/tcp=u:mariadb 6379/tcp=u:redis-server 45876/tcp=u:metrics-agent"
	if got := owners(m); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if nodes["w:apache2"].Kind != NodeWebServer || nodes["u:mariadb"].Kind != NodeProgram || nodes["unknown"].Kind != NodeUnknown {
		t.Errorf("nodes %+v", m.Nodes)
	}

	// ss without control groups: nothing is guessed.
	var plain []string
	for line := range strings.SplitSeq(report, "\n") {
		plain = append(plain, strings.Join(strings.Fields(line)[:7], " "))
	}
	m, _ = built(t, host("apache2", strings.Join(plain, "\n"), ""))
	if got := owners(m); strings.Contains(got, "u:") || !strings.Contains(got, "80/tcp=w:apache2") || !strings.Contains(got, "3306/tcp=unknown") {
		t.Errorf("without control groups %s", got)
	}
	for _, p := range m.Ports {
		if p.Assumed != (p.Port == 80 || p.Port == 443) {
			t.Errorf("assumed %+v", p)
		}
	}
	// Two web servers: which of them has the port stays open.
	m, _ = built(t, host("apache2\nnginx", strings.Join(plain, "\n"), ""))
	if got := owners(m); !strings.Contains(got, "80/tcp=unknown") {
		t.Errorf("two web servers %s", got)
	}

	// root sees the program; two of one interpreter are told apart.
	m, _ = built(t, host("apache2", `ss tcp LISTEN 0 1 *:80 *:* users:(("apache2",pid=1,fd=4))
ss tcp LISTEN 0 1 *:3000 *:* users:(("node",pid=2,fd=4)) ino:1`+service+`one.service
ss tcp LISTEN 0 1 *:3001 *:* users:(("node",pid=3,fd=4)) ino:2`+service+`two.service
ss tcp LISTEN 0 1 *:3002 *:* users:(("node",pid=4,fd=4))`, ""))
	if got := owners(m); got != "80/tcp=w:apache2 3000/tcp=u:one 3001/tcp=u:two 3002/tcp=p:3002" {
		t.Errorf("as root %s", got)
	}
}

// A VPN daemon serves no pages: it must not make the map expect entries.
func TestTailscaleIsNoWebServer(t *testing.T) {
	if strings.Contains(Program, "|tailscaled") {
		t.Error("read as a web server")
	}
}

func TestControlGroups(t *testing.T) {
	long := id("a")
	for in, want := range map[string]string{
		"/": " ", "/init.scope": " ", "/user.slice/user-1000.slice/session-3.scope": " ",
		"/system.slice/ssh.service":                                                 "ssh ",
		`/system.slice/system-postgresql.slice/postgresql@16-main.service`:          "postgresql ",
		`/system.slice/my\x2dapp.service`:                                           "my-app ",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service": "syncthing@1000 ",
		"/user.slice/user-1000.slice/user@1000.service/init.scope":                  " ",
		"/system.slice/docker-" + long + ".scope":                                   " " + long,
		"/docker/" + long: " " + long,
		"/user.slice/user-1000.slice/user@1000.service/app.slice/docker-" + long + ".scope": " " + long,
	} {
		unit, box, _ := parseGroup(in)
		if got := unit + " " + box; got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// A container in the network of the host publishes nothing; its control
// group shows what it listens on.
func TestPortsOfAContainerOnTheHost(t *testing.T) {
	c := box("9", "agent", "host")
	l := listener{proto: "tcp", port: 9000, any: true, both: true, box: c.ID}
	w := newWorld(engineFacts{status: StatusOK, containers: []*container{c}}, []listener{l}, StatusOK, nil, StatusOK, nil)
	b := &builder{m: &Map{}, w: w, work: work()}
	b.ports()
	if got := owners(b.m); got != "9000/tcp="+c.nodeID() {
		t.Error(got)
	}
	if f := w.resolve(hostNet, target{host: "localhost", port: 9000}); f.node != c.nodeID() {
		t.Errorf("target %+v", f)
	}
}

// Such a container may hold a port of web servers whose owner is not seen,
// so the only web server program of the host is not assumed to hold it.
func TestNothingAssumedBesideAContainerOnTheHost(t *testing.T) {
	l := listener{proto: "tcp", port: 443, any: true, both: true}
	for state, want := range map[string]string{"running": "443/tcp=unknown", "exited": "443/tcp=w:cloudflared"} {
		c := box("9", "nginx", "host")
		c.State = state
		w := newWorld(engineFacts{status: StatusOK, containers: []*container{c}}, []listener{l}, StatusOK, nil, StatusOK, nil)
		w.add(Node{ID: "w:cloudflared", Kind: NodeWebServer, Name: "cloudflared", Proxy: "cloudflared"})
		b := &builder{m: &Map{}, w: w, work: work(), running: map[string]bool{"cloudflared": true}}
		b.ports()
		if got := owners(b.m); got != want {
			t.Errorf("%s: %s, want %s", state, got, want)
		}
	}
}

// Systems without systemd or with an older ss still name the account; one
// process with several ports is one block; nothing is merged that is not
// the same.
func TestProgramsWithoutServices(t *testing.T) {
	accounts := "@begin accounts\n|0 root\n|105 mysql\n|33 www-data\n@end accounts ok\n"
	for name, tc := range map[string]struct{ ports, want string }{
		"accounts": {"ss tcp LISTEN 0 80 127.0.0.1:3306 0.0.0.0:* uid:105 ino:1 sk:1 <->\nss tcp LISTEN 0 80 *:33060 *:* uid:105 ino:2 sk:2 <->\nss tcp LISTEN 0 1 *:22 *:* ino:3 sk:3 <->\nss tcp LISTEN 0 1 *:81 *:* uid:77 ino:4",
			"22/tcp=unknown 81/tcp=unknown 3306/tcp=a:mysql 33060/tcp=a:mysql"},
		"kernel table": {"tcp 0100007F:0CEA 105\ntcp 00000000:0016 0\ntcp 00000000:0050 33\nudp 00000000:0035 33", "22/tcp=unknown 53/udp=a:www-data 80/tcp=a:www-data 3306/tcp=a:mysql"},
		"openrc":       {"ss tcp LISTEN 0 80 *:3306 *:* uid:105 ino:1 sk:1 cgroup:/openrc.mariadb <->", "3306/tcp=u:mariadb"},
		"snap":         {"ss tcp LISTEN 0 80 *:9000 *:* ino:1 sk:1 cgroup:/system.slice/snap.lxd.daemon.service <->", "9000/tcp=u:lxd.daemon"},
		"one process":  {`ss tcp LISTEN 0 1 *:3000 *:* users:(("gitea",pid=7,fd=4))` + "\n" + `ss tcp LISTEN 0 1 *:2222 *:* users:(("gitea",pid=7,fd=5))` + "\n" + `ss tcp LISTEN 0 1 *:4000 *:* users:(("gitea",pid=8,fd=5))`, "2222/tcp=p:3000 3000/tcp=p:3000 4000/tcp=p:4000"},
		"one port":     {`ss tcp LISTEN 0 1 127.0.0.1:53 0.0.0.0:* users:(("dnsmasq",pid=7,fd=4))` + "\n" + `ss tcp LISTEN 0 1 192.168.1.5:53 0.0.0.0:* users:(("unbound",pid=9,fd=5))`, "53/tcp=p:53 53/tcp=p:53@192.168.1.5"},
		"other engine": {"ss tcp LISTEN 0 1 *:6443 *:* ino:1 cgroup:/kubepods.slice/cri-containerd-" + id("b") + ".scope <->", "6443/tcp=x:bbbbbbbbbbbb"},
	} {
		m, _ := built(t, host("", tc.ports, "", accounts))
		if got := owners(m); got != tc.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}
}

// Every user names processes, groups and services of a login at will. None
// of them may pass for a service of the system or for another program.
func TestForgedNames(t *testing.T) {
	login := " uid:1000 ino:1 sk:1 cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/"
	for name, tc := range map[string]struct{ ports, want string }{
		"service of a login": {"ss tcp LISTEN 0 1 *:443 *:* ino:1" + service + "nginx.service\nss tcp LISTEN 0 1 *:8443 *:*" + login + "nginx.service", "443/tcp=w:nginx 8443/tcp=u:nginx@1000"},
		"group with a space": {"ss tcp LISTEN 0 1 *:8443 *:*" + login + "x cgroup:/system.slice/nginx.service uid:33 <->", "8443/tcp=a:me"},
		"directory account":  {"ss tcp LISTEN 0 1 *:8443 *:* uid:1234501103 ino:1 cgroup:/user.slice/user@1234501103.service/app.slice/nginx.service", "8443/tcp=u:nginx@1234501103"},
		"same program":       {`ss tcp LISTEN 0 1 *:8443 *:* users:(("nginx",pid=7,fd=3))` + login + "evil.service", "8443/tcp=u:evil@1000"},
		"process as group":   {`ss tcp LISTEN 0 1 *:8443 *:* users:(("cgroup:openrc.q",pid=7,fd=3)) ino:1` + service + "evil.service", "8443/tcp=u:evil"},
		"process as end":     {`ss tcp LISTEN 0 1 *:9000 *:* users:(("sshd",pid=1,fd=3)) ino:1` + "\n" + `ss tcp LISTEN 0 1 *:9001 *:* users:(("a",pid=1,fd=2)",pid=77,fd=3),("b",pid=78,fd=3)) ino:2`, "9000/tcp=p:9000 9001/tcp=p:9001"},
		"old version":        {`ss tcp LISTEN 0 1 *:9000 *:* users:(("sshd",1234,3)) ino:1`, "9000/tcp=p:9000"},
		"container":          {"ss tcp LISTEN 0 1 *:8443 *:*" + login + "docker-" + id("a") + ".scope", "8443/tcp=a:me"},
		"process":            {`ss tcp LISTEN 0 1 *:9000 *:* users:(("sshd",pid=1,fd=3)) ino:1` + "\n" + `ss tcp LISTEN 0 1 *:9001 *:* users:(("a",pid=1,f",pid=77,fd=3)) ino:2`, "9000/tcp=p:9000 9001/tcp=p:9001"},
	} {
		m, _ := built(t, host("nginx 33", tc.ports, "", "@begin accounts\n|1000 me\n@end accounts ok\n"))
		if got := owners(m); got != tc.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}
	s := parseSockets(&section{lines: []string{`ss u_str LISTEN 0 1 /run/a.sock 7 * 0 users:(("app",pid=1,fd=1))`, `ss u_str LISTEN 0 1 /run/a.sock 8 * 0 users:(("evil",pid=2,fd=1))`,
		`ss u_str LISTEN 0 1 /run/b.sock evil 9 * 0 users:(("evil",pid=2,fd=1))`, `ss u_str LISTEN 0 1 /run/c.sock 5000000001 * 0`}})
	if name, listens := s.listening["/run/a.sock"]; name != "" || !listens || len(s.listening) != 2 {
		t.Errorf("%+v", s.listening)
	}
}

// Of a port only the account is known: it is the one web server if that
// runs under this account, and not if it does not.
func TestAssumedByAccount(t *testing.T) {
	accounts := "@begin accounts\n|33 www-data\n|44 games\n@end accounts ok\n"
	ports := "ss tcp LISTEN 0 1 *:80 *:* uid:33 ino:1 sk:1 <->\nss tcp LISTEN 0 1 *:443 *:* uid:44 ino:2 sk:2 <->"
	m, _ := built(t, host("httpd 33\nhttpd 0", ports, "", accounts))
	if got := owners(m); got != "80/tcp=w:httpd 443/tcp=a:games" || !m.Ports[0].Assumed || m.Ports[1].Assumed {
		t.Error(got)
	}
	// Named by the kernel: nothing to assume.
	m, _ = built(t, host("httpd 33", "ss tcp LISTEN 0 1 *:80 *:* uid:33 ino:1 sk:1"+service+"other.service", "", accounts))
	if got := owners(m); got != "80/tcp=u:other" {
		t.Error(got)
	}
}

// A web server under a service of another name is still found; a service
// that runs more than that keeps its own name.
func TestServicesOfOtherNames(t *testing.T) {
	ports := "ss tcp LISTEN 0 1 *:80 *:* ino:1" + service + "snap.cloud.web.service"
	services := func(lines string) string { return "@begin services\n|" + lines + "\n@end services ok\n" }
	m, _ := built(t, host("httpd", ports, "", services("/system.slice/snap.cloud.web.service httpd\n|/system.slice/snap.cloud.web.service sh")))
	if got := owners(m); got != "80/tcp=w:httpd" {
		t.Error(got)
	}
	m, _ = built(t, host("httpd", ports, "", services("/system.slice/snap.cloud.web.service httpd\n|/system.slice/snap.cloud.web.service redis-server")))
	if got := owners(m); got != "80/tcp=u:cloud.web" {
		t.Error(got)
	}
}

// Whatever a server runs: every port and every container has its place.
func TestNothingIsLost(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // repeatable input, no secret
	pick := func(list ...string) string { return list[r.IntN(len(list))] }
	for round := range 400 {
		var ports, services []string
		want := map[string]bool{}
		for range r.IntN(30) {
			port, proto := itoa(1+r.IntN(200)), pick("tcp", "tcp", "udp")
			line := "ss " + proto + " LISTEN 0 1 " + pick("*", "0.0.0.0", "127.0.0.1", "[::]", "[::1]", "10.0.0.7") + ":" + port + " *:*" +
				pick("", ` users:(("nginx",pid=5,fd=1))`, ` users:(("some app",pid=6,fd=1))`, ` users:(("x",pid=7,fd=1),("x",pid=8,fd=1))`) +
				pick("", " uid:33", " uid:4000", " uid:0") + " ino:1 sk:1" +
				pick("", " cgroup:/", service+"never-heard.service", service+"apache2.service", " cgroup:/docker/"+id("c"), " cgroup:/user.slice/x@y.service", " cgroup:unreachable:/x")
			ports = append(ports, line)
			want[port+"/"+proto] = true
		}
		services = append(services, "@begin services\n|/system.slice/never-heard.service "+pick("nginx", "apache2", "thing")+"\n@end services ok\n@begin accounts\n|33 www-data\n@end accounts ok\n")
		m, nodes := built(t, host(pick("", "nginx", "apache2\nnginx", "caddy"), strings.Join(ports, "\n"), "", services...))
		if len(nodes) != len(m.Nodes) {
			t.Fatalf("round %d: a block twice: %+v", round, m.Nodes)
		}
		for _, p := range m.Ports {
			delete(want, itoa(p.Port)+"/"+p.Protocol)
			if n, ok := nodes[p.Node]; p.Protocol == "tcp" && (!ok || n.Name == "" && n.Kind != NodeUnknown) {
				t.Fatalf("round %d: port %d without a place: %+v\n%s", round, p.Port, p, strings.Join(ports, "\n"))
			}
		}
		if len(want) > 0 {
			t.Fatalf("round %d: lost %v", round, want)
		}
	}
}

func TestSocketTargets(t *testing.T) {
	caddy := func(path string) string {
		return "@begin config caddy host\n@file /etc/caddy/Caddyfile\n|site.test {\n| reverse_proxy unix/" + path + "\n|}\n@eof\n@end config caddy host ok\n"
	}
	const listens = "ss u_str LISTEN 0 4096 /run/board/web.sock 77 * 0 <-> ino:7 dev:0/2 peers:\n"
	const owns = "run board.service board\nrun systemd-resolved.service systemd/resolve\n"
	for name, tc := range map[string]struct{ sockets, path, want string }{
		"service":       {listens + owns, "/run/board/web.sock", "u:board "},
		"old path":      {listens + owns, "/var/run/board/web.sock", "u:board "},
		"not listening": {owns, "/run/board/web.sock", " socket"},
		"no owner":      {listens, "/run/board/web.sock", " socket"},
		"two owners":    {listens + owns + "run other.service board", "/run/board/web.sock", " socket"},
		"root":          {`ss u_str LISTEN 0 1 /srv/app.sock 7 * 0 users:(("gunicorn",pid=9,fd=5)) <->`, "/srv/app.sock", "s:/srv/app.sock "},
	} {
		m, _ := built(t, host("caddy", "ss tcp LISTEN 0 1 *:443 *:* ino:1"+service+"caddy.service", tc.sockets, caddy(tc.path)))
		if len(m.Routes) != 1 {
			t.Fatalf("%s: routes %+v", name, m.Routes)
		}
		if got := m.Routes[0].To + " " + m.Routes[0].Reason; got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if m.Routes[0].Inferred != strings.HasPrefix(tc.want, "u:") {
			t.Errorf("%s: inferred %v", name, m.Routes[0].Inferred)
		}
		if got := owners(m); got != "443/tcp=w:caddy" {
			t.Errorf("%s: %s", name, got)
		}
	}
	// The path of a container names another file.
	w := testWorld()
	w.sockets = parseSockets(&section{lines: strings.Split(listens+owns, "\n")})
	if f := w.resolve(id("1"), target{socket: "/run/board/web.sock"}); f.reason != "socket" {
		t.Errorf("from a container %+v", f)
	}
}

// The limits of the program on the host do not bind a hostile host.
func TestSocketLimits(t *testing.T) {
	var lines []string
	for i := range 5000 {
		lines = append(lines, "ss u_str LISTEN 0 1 /run/x/"+itoa(i)+" 1 * 0", "run s"+itoa(i)+".service x"+strings.Repeat(" y", 100))
	}
	s := parseSockets(&section{lines: lines})
	if len(s.listening) > maxSockets || len(s.dirs["x"]) != 2 {
		t.Errorf("%d sockets, %d owners", len(s.listening), len(s.dirs["x"]))
	}
}

// One web server of the host may stand behind another.
func TestWebServerBehindAnother(t *testing.T) {
	config := "@begin config nginx host\n@file /etc/nginx/nginx.conf\n|http { server { server_name a.test; location / { proxy_pass http://127.0.0.1:8080; } } }\n@eof\n@end config nginx host ok\n"
	m, nodes := built(t, host("apache2\nnginx", "ss tcp LISTEN 0 1 *:80 *:* ino:1"+service+"nginx.service\nss tcp LISTEN 0 1 127.0.0.1:8080 0.0.0.0:* ino:2"+service+"apache2.service", "", config))
	if len(m.Routes) != 1 || m.Routes[0].To != "w:apache2" || nodes["w:apache2"].Kind != NodeWebServer {
		t.Errorf("%+v", m.Routes)
	}
}

func TestMountedSettingsAreNoData(t *testing.T) {
	for path, want := range map[string]bool{"/opt/app/nginx.conf": true, "/opt/app/config.YAML": true, "/srv/data": false, "/srv/paperless/consume": false, "/srv/app.db": false, "/srv/conf.d": false} {
		if settingsFile(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
}

// The part of the program that lists socket files, with stand-ins for the
// commands. systemd prints the directory before the name of its service.
func TestCollectSockets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	_, rest, ok := strings.Cut(Program, "\nbegin sockets\n")
	part, _, end := strings.Cut(rest, "\nbegin hosts\n")
	if !ok || !end {
		t.Fatal("the program changed its order")
	}
	part = strings.Replace(part, "[ -d /run/systemd/system ]", "true", 1)
	script := `quote() { sed 's/^/|/'; }
end() { printf '\n@end %s %s\n' "$1" "$2"; }
have() { :; }
timeout() { shift; "$@"; }
ss() { printf '%s\n' 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port' 'u_str LISTEN 0 1 /run/a/a.sock 1 * 0' 'u_str LISTEN 0 1 @hidden 2 * 0'; }
systemctl() { printf 'RuntimeDirectory=\nId=cron.service\n\nRuntimeDirectory=a a/b\nId=first.service\n\nRuntimeDirectory=c\nId=last.service\n'; }
` + part
	out, err := exec.CommandContext(t.Context(), "sh", "-c", script).CombinedOutput() //nolint:gosec // fixed shell
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	r, _ := parseReport(mapMarker + "\n@begin sockets\n" + string(out) + "@end map ok\n")
	if got, want := r.sections["sockets"].lines, []string{"ss u_str LISTEN 0 1 /run/a/a.sock 1 * 0", "run first.service a a/b", "run last.service c"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// Versions of ss without control groups still list the ports.
func TestCollectPortsWithoutGroups(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	_, rest, _ := strings.Cut(Program, "\nlisteners() {")
	part, _, ok := strings.Cut(rest, "\n}\n")
	if !ok {
		t.Fatal("the program changed its order")
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-c", `timeout() { shift; "$@"; }
ss() { [ "$1" = -lntup ] && echo plain || { echo half; return 1; }; }
listeners() {`+part+"\n}\nlisteners").CombinedOutput() //nolint:gosec // fixed shell
	if err != nil || string(out) != "plain\n" {
		t.Errorf("%v %q", err, out)
	}
}
