package sftp

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"os"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// A name that is not valid UTF-8 is listed in a form the page can send
// back, and that form addresses the file itself.
func TestInvalidUTF8NameIsListedAndAddressable(t *testing.T) {
	b, root := newLocal(t, Options{})
	put(t, root+"/d/bad\xffutf8", []byte("payload"), 0o644)
	put(t, root+"/d/ok", nil, 0o644)

	l, err := b.OpenListing(ctx(t), root+"/d")
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := l.Next(ctx(t), 10)
	_ = l.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(entries); err != nil {
		t.Fatalf("listing cannot be sent: %v", err)
	}
	var bad files.Entry
	for _, e := range entries {
		if e.Name != "ok" {
			bad = e
		}
	}
	p, err := files.CleanTarget(bad.Path)
	if err != nil {
		t.Fatalf("listed path %q refused: %v", bad.Path, err)
	}
	if _, err := b.Stat(ctx(t), p, false); err != nil {
		t.Fatal(err)
	}
	r, err := b.Open(ctx(t), p, files.Range{Length: -1})
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || !bytes.Equal(data, []byte("payload")) {
		t.Fatalf("read %q, %v", data, err)
	}
	renamed := root + "/d/" + bad.Name + "2"
	if err := b.Rename(ctx(t), p, renamed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root + "/d/bad\xffutf82"); err != nil {
		t.Fatalf("rename did not keep the raw bytes: %v", err)
	}
	if err := b.Remove(ctx(t), renamed, false, files.Budget{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root + "/d/bad\xffutf82"); !os.IsNotExist(err) {
		t.Fatal("file not removed")
	}
	// A tree with such a name is walked and removed as well.
	put(t, root+"/t/x\xfe", nil, 0o644)
	if err := b.Remove(ctx(t), root+"/t", true, files.Budget{}); err != nil {
		t.Fatal(err)
	}
}
