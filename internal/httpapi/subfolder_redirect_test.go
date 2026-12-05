package httpapi

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/config"
)

// Behind a proxy that strips APPLICATION_ROOT, every redirect the edge
// sends must stay below the prefix the browser sees, the mux's own
// redirects to the clean path or to the path with a trailing slash too.
func TestCleanPathRedirectKeepsForwardedPrefix(t *testing.T) {
	e := newEdge(t, withConfig(func(c *config.Config) {
		c.Proxies.Hops = 1
		c.ApplicationRoot = "/webssh"
	}))
	prefixed := map[string]string{"X-Forwarded-For": "192.0.2.7", "X-Forwarded-Prefix": "/webssh"}
	root := map[string]string{"X-Forwarded-For": "192.0.2.7"}
	for _, tc := range []struct {
		target  string
		headers map[string]string
		want    string
	}{
		{"/static", prefixed, "/webssh/static/"},
		{"/static//js/app.js", prefixed, "/webssh/static/js/app.js"},
		{"/x/../login?next=%2Fwebssh%2F", prefixed, "/webssh/login?next=%2Fwebssh%2F"},
		{"/static", root, "/static/"},
		{"/x/../login", root, "/login"},
		// A redirect the edge builds itself already carries the prefix.
		{"/settings", prefixed, "/webssh/login?next=%2Fwebssh%2Fsettings"},
	} {
		w := e.do(req{target: tc.target, remote: "127.0.0.1:4000", headers: tc.headers})
		if w.Code < 300 || w.Code >= 400 {
			t.Fatalf("%s: status %d, want a redirect", tc.target, w.Code)
		}
		if loc := w.Header().Get("Location"); loc != tc.want {
			t.Errorf("%s (prefix %q): Location %q, want %q", tc.target, tc.headers["X-Forwarded-Prefix"], loc, tc.want)
		}
	}
}
