package transfer_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/transfer"
)

// Reads follow links (docs/development/contracts.md): a linked file such
// as sites-enabled/default downloads with the content of its target under
// the link's name. A link to a folder and a dangling link stay NOT_FOUND.
func TestDownloadFollowsLinkToFile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.a.PutFile("/etc/nginx/sites-available/default", []byte("server {}\n"))
	e.a.PutLink("/etc/nginx/sites-enabled/default", "/etc/nginx/sites-available/default")
	e.a.PutLink("/etc/nginx/to-dir", "/etc/nginx/sites-available")
	e.a.PutLink("/etc/nginx/dangling", "/etc/nginx/missing")
	pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-session:a", Direction: transfer.Download, Path: "/etc/nginx/sites-enabled/default"})
	r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0)
	if r.Code != http.StatusOK || r.Body.String() != "server {}\n" {
		t.Fatalf("download of a linked file: %d %s", r.Code, r.Body.String())
	}
	if cd := r.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="default"`) {
		t.Fatalf("Content-Disposition %q", cd)
	}
	for _, p := range []string{"/etc/nginx/to-dir", "/etc/nginx/dangling"} {
		pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-session:a", Direction: transfer.Download, Path: p})
		if r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0); r.Code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", p, r.Code, r.Body.String())
		}
	}
	e.idle()
}
