package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bifrost0x/webssh/internal/httpapi"
)

// The workspace page tells the scripts whether the request passed the
// HTTPS checks of the saved passwords and of automation.
func TestPagesTransport(t *testing.T) {
	plain := httptest.NewRequest(http.MethodGet, "http://webssh.example/", nil)
	secure := httptest.NewRequest(http.MethodGet, "https://webssh.example/", nil)
	secure.TLS = &tls.ConnectionState{}
	loopback := func(*http.Request) bool { return true }
	cases := []struct {
		name             string
		r                *http.Request
		automationSecure func(*http.Request) bool
		https, auto      bool
	}{
		{"plain HTTP", plain, nil, false, false},
		{"TLS", secure, nil, true, true},
		{"automation loopback exception", plain, loopback, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pg := &pages{automationSecure: c.automationSecure}
			var d httpapi.PageData
			pg.transport(&d, c.r)
			if d.ReachedOverHTTPS != c.https || d.AutomationSecure != c.auto {
				t.Fatalf("ReachedOverHTTPS = %v, AutomationSecure = %v; want %v, %v",
					d.ReachedOverHTTPS, d.AutomationSecure, c.https, c.auto)
			}
		})
	}
}
