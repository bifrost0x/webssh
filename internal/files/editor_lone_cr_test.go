package files_test

import (
	"context"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// A textarea turns every CR that no LF follows into LF (HTML value
// normalization), and the review diff compares two normalized texts. A
// file with such a CR (progress output, classic Mac endings, a stray CR in
// a config) would change in bytes nobody touched with the first save, so
// the editor refuses it; preview and download keep working.
func TestEditRefusesLoneCarriageReturns(t *testing.T) {
	t.Parallel()
	f := newFixture(t, files.Options{})
	ctx := context.Background()
	c := caller(alice)
	for _, raw := range []string{"title\nstep 1\rstep 2\rdone\n", "a\r", "\rb", "a\r\r\nb"} {
		f.b.PutFile("/var/log/run.txt", []byte(raw))
		_, err := f.svc.OpenEdit(ctx, c, f.id, "/var/log/run.txt")
		wantCode(t, err, fault.FileBinary)
		if r := fault.DetailsOf(err)["reason"]; r != files.EditReasonLoneCR {
			t.Fatalf("reason of %q: %v", raw, r)
		}
		pv, err := f.svc.Preview(ctx, c, files.PreviewRequest{SourceID: f.id, Path: "/var/log/run.txt"})
		if err != nil || pv.Text != raw {
			t.Fatalf("preview of %q: %q, %v", raw, pv.Text, err)
		}
	}
	for _, raw := range []string{"a\r\nb\r\n", "a\nb\r\n", "plain\n", ""} {
		f.b.PutFile("/etc/ok", []byte(raw))
		if _, err := f.svc.OpenEdit(ctx, c, f.id, "/etc/ok"); err != nil {
			t.Fatalf("open %q: %v", raw, err)
		}
	}
}
