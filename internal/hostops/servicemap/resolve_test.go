package servicemap

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var testTime = time.Unix(1_800_000_000, 0)

func id(c string) string { return strings.Repeat(c, 64) }

func box(char, name, netmode string, nets ...string) *container {
	c := &container{ID: id(char), Name: name, State: "running", NetMode: netmode, Image: name, labels: map[string]string{}}
	for i, n := range nets {
		net, ip, _ := strings.Cut(n, "=")
		c.Networks = append(c.Networks, &network{Name: net, IP: ip, Aliases: []string{name + "-svc"}})
		_ = i
	}
	return c
}

func publish(c *container, ip string, host, port string) *container {
	c.Ports = map[string][]binding{port + "/tcp": {{HostIP: ip, HostPort: host}}}
	c.forwards = binds(c.Ports)
	return c
}

func testWorld() *world {
	stopped := box("7", "stopped", "bridge2", "app=")
	stopped.State, stopped.Bindings = "exited", map[string][]binding{"80/tcp": {{HostPort: "8500"}}}
	stopped.declares = binds(stopped.Bindings)
	vpnUser := box("5", "torrent", "container:"+id("4"))
	extra := box("8", "extra", "app", "app=10.1.0.8")
	extra.ExtraHosts = []string{"host.docker.internal:host-gateway", "nas:192.168.1.9"}
	e := engineFacts{status: StatusOK, containers: []*container{
		box("1", "proxy", "app", "app=10.1.0.2", "bridge=172.17.0.2"),
		box("2", "web", "app", "app=10.1.0.3"),
		publish(box("3", "other", "far", "far=10.2.0.3"), "0.0.0.0", "8300", "80"),
		publish(box("4", "vpn", "app", "app=10.1.0.4"), "127.0.0.1", "8400", "9091"),
		vpnUser,
		box("6", "plain", "bridge", "bridge=172.17.0.6"),
		stopped, extra,
		box("9", "onhost", "host"),
		publish(box("a", "v6", "far", "far=10.2.0.9"), "::1", "8600", "80"),
	}}
	l := []listener{{proto: "tcp", addr: netip.IPv4Unspecified(), any: true, port: 9000, program: "node"},
		{proto: "tcp", addr: netip.MustParseAddr("127.0.0.1"), port: 9100}}
	a := []address{{"lo", netip.MustParsePrefix("127.0.0.1/8")}, {"eth0", netip.MustParsePrefix("192.168.1.5/24")},
		{"docker0", netip.MustParsePrefix("172.17.0.1/16")}, {"br-abc", netip.MustParsePrefix("10.1.0.1/24")}}
	return newWorld(e, l, StatusOK, a, StatusOK, map[string]netip.Addr{"backend": netip.MustParseAddr("192.168.1.77")})
}

// The same name and the same address mean different things for a web
// server on the host and for one in a container.
func TestResolve(t *testing.T) {
	w := testWorld()
	in, extra, onHost := id("1"), id("8"), hostNet
	for _, tc := range []struct{ space, target, want string }{
		{in, "web:80", "web"},
		{in, "web-svc:80", "web"},
		{in, "WEB:80", "web"},
		{in, "other:80", "!no_shared_network"},
		{in, "plain:80", "!default_bridge"},
		{in, "nothing:80", "!name"},
		{in, "stopped:80", "stopped"},
		{in, "10.1.0.3:80", "web"},
		{in, "10.2.0.3:80", "!no_shared_network"},
		{in, "10.1.0.99:80", "!no_container"},
		{in, "172.17.0.6:80", "plain"},
		{in, "127.0.0.1:9000", "!itself"},
		{in, "localhost:80", "!itself"},
		{in, "192.168.1.5:8300", "other"},
		{in, "192.168.1.5:9000", "node"},
		{in, "192.168.1.5:9100", "!no_listener"},
		{in, "192.168.1.5:8400", "!no_listener"},
		{in, "172.17.0.1:9000", "node"},
		{in, "192.168.1.40:80", "192.168.1.40"},
		{in, "host.docker.internal:9000", "!host_internal"},
		{extra, "host.docker.internal:9000", "node"},
		{extra, "nas:5000", "192.168.1.9"},
		{id("4"), "localhost:9091", "!shared_network"},
		{onHost, "127.0.0.1:9000", "node"},
		{onHost, "127.0.0.1:9100", "p:9100"},
		{onHost, "127.0.0.1:8400", "vpn"},
		{onHost, "127.0.0.1:8300", "other"},
		{onHost, "192.168.1.5:8400", "!no_listener"},
		{onHost, "localhost:8600", "v6"},
		{onHost, "127.0.0.1:8600", "!no_listener"},
		{onHost, "127.0.0.1:8500", "stopped"},
		{onHost, "127.0.0.1:7777", "!no_listener"},
		{onHost, "10.1.0.3:80", "web"},
		{onHost, "web:80", "!name"},
		{onHost, "backend:80", "192.168.1.77"},
	} {
		tg, ok := parseTarget(tc.target, "http")
		if !ok {
			t.Fatal(tc.target)
		}
		f := w.resolve(tc.space, tg)
		got := "!" + f.reason
		if f.node != "" {
			if got = w.nodes[f.node].Name; got == "" {
				got = f.node
			}
		}
		if got != tc.want {
			t.Errorf("%.4s -> %s: %s, want %s", tc.space, tc.target, got, tc.want)
		}
	}
	if len(w.nodes["c:"+id("5")[:12]].Shares) != 1 {
		t.Error("shared network namespace not named")
	}
}

// Without the ports or the engine nothing may be called missing.
func TestResolveWithGaps(t *testing.T) {
	tg, _ := parseTarget("127.0.0.1:7777", "http")
	w := testWorld()
	w.portsRead = false
	if f := w.resolve(hostNet, tg); f.reason != "ports" {
		t.Errorf("ports %+v", f)
	}
	w = testWorld()
	w.engine.status = StatusDenied
	if f := w.resolve(hostNet, tg); f.reason != "engine" {
		t.Errorf("engine %+v", f)
	}
	tg, _ = parseTarget("web:80", "http")
	if f := w.resolve(id("1"), tg); f.reason != "engine" {
		t.Errorf("name %+v", f)
	}
}

func TestTargets(t *testing.T) {
	for in, want := range map[string]string{"http://a": "a:80", "https://A.b": "a.b:443", "http://user:pass@a:1/x": "a:1", "[::1]:5": "[::1]:5", "http://[::1]": "[::1]:80",
		"a_b:1": "a_b:1", "unix:/run/x:/y": "/run/x", "http://a:0": "", "http://a:99999": "", "http://": "", "a b:1": "", "a:1:2": ""} {
		got, ok := parseTarget(in, "http")
		if ok != (want != "") || ok && got.show() != want {
			t.Errorf("%s: %v %q", in, ok, got.show())
		}
	}
}
