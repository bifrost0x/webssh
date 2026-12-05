package transfer_test

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/filestest"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// lateCancel installs the file, then cancels the transfer before the
// writer returns: the cancel arrives after the destination was replaced.
type lateCancel struct {
	*filestest.Backend
	cancel func()
}

func (b lateCancel) Write(ctx context.Context, p string, src io.Reader, o files.WriteOptions) (files.WriteResult, error) {
	res, err := b.Backend.Write(ctx, p, src, o)
	if err == nil {
		b.cancel()
	}
	return res, err
}

// A cancel that comes after the content was installed must not report the
// transfer as cancelled: the page would tell the user the destination is
// unchanged while the new content (with replace: instead of the old one)
// is in place.
func TestCancelAfterInstallReportsCompleted(t *testing.T) {
	t.Parallel()
	t.Run("upload", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		var id string
		e.src.add("sftp-quick:late", e.owner, lateCancel{e.a, func() { e.m.CancelFor(e.owner.UserID, id) }})
		pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-quick:late", Direction: transfer.Upload, Path: "/up.txt"})
		id = pr.TransferID
		r := e.do(e.owner, http.MethodPost, pr.URL, body([]byte("new")), 3)
		if r.Code != http.StatusOK {
			t.Fatalf("upload: %d %s", r.Code, r.Body.String())
		}
		if got, _ := e.a.File("/up.txt"); string(got) != "new" {
			t.Fatalf("installed %q", got)
		}
		e.idle()
	})
	t.Run("copy", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		ids := make(chan string, 1)
		e.src.add("sftp-quick:late", e.owner, lateCancel{e.b, func() { e.m.CancelFor(e.owner.UserID, <-ids) }})
		e.a.PutFile("/f.txt", []byte("new"))
		id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/f.txt",
			DestID: "sftp-quick:late", DestPath: "/f.txt", RequestID: "r"})
		if err != nil {
			t.Fatal(err)
		}
		ids <- id
		if ev := e.ev.wait(t, id); ev.State != transfer.Completed {
			t.Fatalf("%+v %+v", ev, ev.Failure)
		}
		e.idle()
	})
}
