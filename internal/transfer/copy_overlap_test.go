package transfer_test

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// A folder copied onto one of its ancestors or into its own subtree on the
// same source would overwrite files of the source tree before they are
// read: /srv/b/b/f lands on /srv/b/f, which is then copied to /srv/f. The
// copy is refused before anything is written, as a move is.
func TestCopyRefusesOverlappingFolders(t *testing.T) {
	t.Parallel()
	for _, to := range []string{"/srv", "/", "/srv/b/b", "/srv/b/new"} {
		e := newEnv(t)
		e.a.PutFile("/srv/b/f", []byte("original f"))
		e.a.PutFile("/srv/b/b/f", []byte("nested f"))
		_, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/srv/b",
			DestID: "sftp-session:a", DestPath: to, RequestID: "r", Policy: transfer.ConflictReplace})
		if !fault.Is(err, fault.InvalidRequest) {
			t.Fatalf("copy /srv/b to %s: %v, want %s", to, err, fault.InvalidRequest)
		}
		// The reason tells the page this refusal from a malformed request;
		// "/" names no target and is refused as an invalid path first.
		if r := fault.DetailsOf(err)["reason"]; to != "/" && r != transfer.ReasonOverlap {
			t.Fatalf("copy /srv/b to %s: reason %v, want %s", to, r, transfer.ReasonOverlap)
		}
		if got, _ := e.a.File("/srv/b/f"); string(got) != "original f" {
			t.Fatalf("copy /srv/b to %s changed /srv/b/f: %q", to, got)
		}
		if _, err := e.a.Stat(t.Context(), "/srv/f", false); !fault.Is(err, fault.FileNotFound) {
			t.Fatalf("copy /srv/b to %s wrote /srv/f: %v", to, err)
		}
		e.idle()
	}
}

// A sibling whose name starts with the source's name is not inside it.
func TestCopyToSiblingWithCommonPrefix(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.a.PutFile("/srv/b/f", []byte("f"))
	id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/srv/b",
		DestID: "sftp-session:a", DestPath: "/srv/bb", RequestID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.ev.wait(t, id); ev.State != transfer.Completed {
		t.Fatalf("%+v", ev)
	}
	if got, _ := e.a.File("/srv/bb/f"); string(got) != "f" {
		t.Fatalf("copied %q", got)
	}
	e.idle()
}

// Two sources on the same server (a terminal session and a quick connect)
// have different ids but one file system: the overlap is found on the
// canonical paths, and the copy fails before anything is written.
func TestCopyRefusesOverlapAcrossSourcesOfOneServer(t *testing.T) {
	t.Parallel()
	describe := func(_ int64, _, id string) (files.Descriptor, bool) {
		return files.Descriptor{SourceID: id, Kind: files.KindSFTP, Endpoint: "h:22", Target: "alice@h:22"}, true
	}
	e := newEnv(t, func(o *transfer.Options) { o.Describe = describe })
	e.src.add("sftp-quick:same", e.owner, e.a)
	e.a.PutFile("/srv/b/f", []byte("original f"))
	e.a.PutFile("/srv/b/b/f", []byte("nested f"))
	id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/srv/b",
		DestID: "sftp-quick:same", DestPath: "/srv", RequestID: "r", Policy: transfer.ConflictReplace})
	if err != nil {
		t.Fatal(err)
	}
	ev := e.ev.wait(t, id)
	if ev.State == transfer.Completed {
		t.Fatalf("copy onto the ancestor completed: %+v", ev)
	}
	if f := ev.Failure; f == nil || f.Code != fault.TransferUnavailable || f.Reason != transfer.ReasonOverlap {
		t.Fatalf("failure %+v, want %s with reason %s", f, fault.TransferUnavailable, transfer.ReasonOverlap)
	}
	if got, _ := e.a.File("/srv/b/f"); string(got) != "original f" {
		t.Fatalf("/srv/b/f changed: %q", got)
	}
	if _, err := e.a.Stat(t.Context(), "/srv/f", false); !fault.Is(err, fault.FileNotFound) {
		t.Fatalf("wrote /srv/f: %v", err)
	}
	e.idle()
}
