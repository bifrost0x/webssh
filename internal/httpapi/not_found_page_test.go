package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/config"
)

// A browser that opens an unknown address gets the error page with a way
// back; every other client keeps the mux's plain answers.
func TestUnknownPageShowsErrorPageToBrowsers(t *testing.T) {
	e := newEdge(t)
	e.h.renderer = testRenderer(t)
	html := map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
	for _, tc := range []struct {
		method, target string
		headers        map[string]string
		status         int
		page           bool
	}{
		{http.MethodGet, "/dashboard", html, http.StatusNotFound, true},
		{http.MethodGet, "/settings/", html, http.StatusNotFound, true},
		{http.MethodHead, "/dashboard", html, http.StatusNotFound, true},
		{http.MethodGet, "/dashboard", nil, http.StatusNotFound, false},
		{http.MethodGet, "/static/nope.js", map[string]string{"Accept": "*/*"}, http.StatusNotFound, false},
		{http.MethodGet, "/api/nope", html, http.StatusNotFound, false},
		{http.MethodGet, "/dashboard", map[string]string{"Accept": "application/json"}, http.StatusNotFound, false},
		{http.MethodPost, "/dashboard", html, http.StatusNotFound, false},
		{http.MethodDelete, "/health", html, http.StatusMethodNotAllowed, false},
		{http.MethodGet, "/static", html, http.StatusTemporaryRedirect, false},
	} {
		w := e.do(req{method: tc.method, target: tc.target, headers: tc.headers})
		name := tc.method + " " + tc.target + " " + tc.headers["Accept"]
		if w.Code != tc.status {
			t.Errorf("%s: status %d, want %d", name, w.Code, tc.status)
			continue
		}
		body := w.Body.String()
		// A HEAD answer has no body, so its Content-Type tells.
		isPage := strings.Contains(body, `data-i18n="errors.notFoundTitle"`) ||
			tc.method == http.MethodHead && strings.HasPrefix(w.Header().Get("Content-Type"), "text/html")
		if isPage != tc.page {
			t.Errorf("%s: error page %v, want %v: %s", name, isPage, tc.page, body)
			continue
		}
		if tc.page && tc.method == http.MethodGet && !strings.Contains(body, `href="/"`) {
			t.Errorf("%s: page without the link home: %s", name, body)
		}
		if tc.status == http.StatusNotFound && !tc.page && body != "404 page not found\n" {
			t.Errorf("%s: body %q, want the plain answer", name, body)
		}
	}
}

func TestUnknownPageLinksBelowTheForwardedPrefix(t *testing.T) {
	e := newEdge(t, withConfig(func(c *config.Config) {
		c.Proxies.Hops = 1
		c.ApplicationRoot = "/webssh"
	}))
	e.h.renderer = testRenderer(t)
	w := e.do(req{target: "/dashboard", remote: "127.0.0.1:4000", headers: map[string]string{
		"Accept": "text/html", "X-Forwarded-For": "192.0.2.7", "X-Forwarded-Prefix": "/webssh",
	}})
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `href="/webssh/"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
