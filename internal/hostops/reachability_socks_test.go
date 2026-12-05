package hostops

import (
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

// A saved SOCKS5 proxy is any host:port the account typed in. Counting it
// reachable once TCP connects would tell open from closed ports, with
// latency, for arbitrary services; only an endpoint that answers the
// SOCKS5 method offer counts.
func TestReachabilitySOCKSProxyMustAnswerSOCKS5(t *testing.T) {
	hosts := []ReachHost{
		{ID: "redis", Host: "127.0.0.1", Port: 6379, SOCKSProxyID: "p1"},
		{ID: "http", Host: "127.0.0.1", Port: 8080, SOCKSProxyID: "p2"},
		{ID: "closed", Host: "127.0.0.1", Port: 9, SOCKSProxyID: "p3"},
		{ID: "socks", Host: "127.0.0.1", Port: 1080, SOCKSProxyID: "p4"},
		{ID: "socks-auth", Host: "127.0.0.1", Port: 1081, SOCKSProxyID: "p5"},
	}
	h, _, _ := reachFixture(hosts, map[string]string{
		"127.0.0.1:6379": "silent",
		"127.0.0.1:8080": "text:HTTP/1.1 400 Bad Request\r\n\r\n",
		"127.0.0.1:1080": "text:\x05\x00",
		// A proxy that requires a password still answers as SOCKS5.
		"127.0.0.1:1081": "text:\x05\xff",
	})
	h.Check.deadline = 3 * time.Second
	_, body := reachRequest(t, h, principaltest.User(1), "")
	results := body["results"].(map[string]any)
	for id, want := range map[string]string{
		"redis": "unreachable", "http": "unreachable", "closed": "unreachable",
		"socks": "reachable", "socks-auth": "reachable",
	} {
		r := results[id].(map[string]any)
		if got := r["state"]; got != want {
			t.Errorf("%s: state %v, want %s", id, got, want)
		}
		if _, latency := r["latency_ms"]; latency != (want == "reachable") {
			t.Errorf("%s: latency reported %v", id, latency)
		}
	}
}
