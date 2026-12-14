//go:build lab

package transfer_test

import (
	"archive/zip"
	"bytes"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// rawSFTP is a plain SFTP client on ssh-modern as pwuser, for what the
// backend never creates itself (links, backslash names).
func rawSFTP(t *testing.T) *pkgsftp.Client {
	t.Helper()
	s := lab(t).Services["ssh-modern"]
	cfg := &ssh.ClientConfig{User: "pwuser", Auth: []ssh.AuthMethod{ssh.Password(labSecret(t, "secrets/ssh-pwuser"))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey()} // #nosec G106 -- lab container
	conn, err := ssh.Dial("tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pkgsftp.NewClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = conn.Close() })
	return c
}

func TestLabDownloadFollowsLinkToFile(t *testing.T) {
	e, backends := labEnv(t, transfer.DefaultLimits)
	b := backends["sftp-quick:lab"]
	dir := workdir(t, b)
	labWrite(t, b, dir+"/real.conf", []byte("server {}\n"))
	if err := rawSFTP(t).Symlink(dir+"/real.conf", dir+"/linked.conf"); err != nil {
		t.Fatal(err)
	}
	pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-quick:lab", Direction: transfer.Download, Path: dir + "/linked.conf"})
	r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0)
	if r.Code != http.StatusOK || r.Body.String() != "server {}\n" {
		t.Fatalf("download of a linked file: %d %s", r.Code, r.Body.String())
	}
	e.idle()
}

// A folder holding a name with a backslash downloads as ZIP (the backslash
// becomes "_") and can be deleted as a whole.
func TestLabBackslashNameInTree(t *testing.T) {
	e, backends := labEnv(t, transfer.DefaultLimits)
	b := backends["sftp-quick:lab"]
	dir := workdir(t, b)
	if err := b.Mkdir(t.Context(), dir+"/d"); err != nil {
		t.Fatal(err)
	}
	f, err := rawSFTP(t).Create(dir + `/d/a\b.txt`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-quick:lab", Direction: transfer.Download, Path: dir + "/d", Archive: true})
	r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0)
	if r.Code != http.StatusOK {
		t.Fatalf("zip: %d %s", r.Code, r.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(r.Body.Bytes()), int64(r.Body.Len()))
	if err != nil || len(zr.File) != 1 || zr.File[0].Name != "d/a_b.txt" {
		t.Fatalf("zip members %v, %v", zr, err)
	}
	if err := b.Remove(t.Context(), dir+"/d", true, files.Budget{}); err != nil {
		t.Fatalf("recursive delete: %v", err)
	}
	e.idle()
}

// /proc files report size 0 over SFTP; the download carries their content.
func TestLabDownloadVirtualFile(t *testing.T) {
	e, _ := labEnv(t, transfer.DefaultLimits)
	pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-quick:lab", Direction: transfer.Download, Path: "/proc/version"})
	r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0)
	if r.Code != http.StatusOK || !strings.HasPrefix(r.Body.String(), "Linux version") {
		t.Fatalf("download of /proc/version: %d %q", r.Code, r.Body.String())
	}
	e.idle()
}
