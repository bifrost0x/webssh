package transfer_test

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// A backslash is an ordinary character of a POSIX name. Within one source
// a folder holding such a name is copied as it is; to another source,
// where it may be a separator (SMB, Windows), the copy is refused before
// anything is written, as the page refuses it.
func TestCopyOfBackslashNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.a.PutFile(`/src/a\b.txt`, []byte("x"))
	id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/src",
		DestID: "sftp-session:a", DestPath: "/dst", RequestID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.ev.wait(t, id); ev.State != transfer.Completed {
		t.Fatalf("same source: %+v %+v", ev, ev.Failure)
	}
	if got, _ := e.a.File(`/dst/a\b.txt`); string(got) != "x" {
		t.Fatalf("copied %q", got)
	}

	id, err = e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/src",
		DestID: "smb-quick:b", DestPath: "/dst", RequestID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.ev.wait(t, id); ev.State != transfer.Failed || ev.Failure.Code != fault.TransferUnavailable {
		t.Fatalf("other source: %+v %+v", ev, ev.Failure)
	}
	if e.b.Has("/dst") {
		t.Fatal("the refused copy created /dst")
	}
	e.idle()
}
