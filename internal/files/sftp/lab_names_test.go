//go:build lab

package sftp_test

import (
	"context"
	json "encoding/json/v2"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/sftp"
)

// TestLabNamesOfTheServer: OpenSSH hands out names as bytes. A name that
// is not valid UTF-8 is listed, can be sent as JSON and addresses the
// file; a link loop is not found, as OpenSSH reports ELOOP.
func TestLabNamesOfTheServer(t *testing.T) {
	r := newRig(t, sftp.Options{})
	b := r.open(t, r.modern(t))
	dir := workdir(t, b)
	c := context.Background()
	if out, err := exec(t, r, "cd "+dir+" && printf data > \"$(printf 'bad\\377name')\" && ln -s a b && ln -s b a"); err != nil {
		t.Fatalf("setup: %v %s", err, out)
	}
	l, err := b.OpenListing(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := l.Next(c, 10)
	_ = l.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(entries); err != nil {
		t.Fatalf("listing cannot be sent: %v", err)
	}
	var bad string
	for _, e := range entries {
		if strings.HasPrefix(e.Name, "bad") {
			bad = e.Path
		}
	}
	p, err := files.CleanTarget(bad)
	if err != nil {
		t.Fatalf("listed path %q: %v", bad, err)
	}
	if got := read(t, b, p); string(got) != "data" {
		t.Fatalf("read %q", got)
	}
	if err := b.Rename(c, p, p+"2"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec(t, r, "test -f \""+dir+"/$(printf 'bad\\377name2')\""); err != nil {
		t.Fatalf("renamed file not under its raw name: %v %s", err, out)
	}
	if err := b.Remove(c, p+"2", false, files.Budget{}); err != nil {
		t.Fatal(err)
	}
	_, err = b.OpenListing(c, dir+"/a")
	wantCode(t, err, fault.FileNotFound)
}
