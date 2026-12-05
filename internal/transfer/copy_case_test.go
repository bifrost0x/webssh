package transfer_test

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// A tree from a case-sensitive source may hold names that differ only in
// case. A case-insensitive destination (SMB) stores them under one name,
// so one file would overwrite the other while the copy reports success.
// Such a copy fails before anything is written.
func TestCopyRefusesCaseCollisionsOnCaseInsensitiveDestination(t *testing.T) {
	t.Parallel()
	for _, tree := range [][]string{
		{"/src/a.txt", "/src/A.txt"},
		{"/src/Dir/x", "/src/dir/y"},
		{"/src/sub/Name", "/src/sub/name/inner"},
	} {
		for _, policy := range []transfer.ConflictPolicy{transfer.ConflictError, transfer.ConflictReplace} {
			e := newEnv(t)
			caps := e.b.Capabilities()
			caps.CaseInsensitive = true
			e.b.SetCapabilities(caps)
			for _, p := range tree {
				e.a.PutFile(p, []byte(p))
			}
			id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/src",
				DestID: "smb-quick:b", DestPath: "/dst", RequestID: "r", Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			ev := e.ev.wait(t, id)
			if ev.State != transfer.Failed || ev.Failure == nil || ev.Failure.Code != fault.FileConflict || ev.Failure.Reason != transfer.ReasonCaseCollision {
				t.Fatalf("%v %s: %+v %+v", tree, policy, ev, ev.Failure)
			}
			if e.b.Has("/dst") {
				t.Fatalf("%v %s: the refused copy created /dst", tree, policy)
			}
			e.idle()
		}
	}
}

// On a case-sensitive destination the same tree is copied as it is.
func TestCopyKeepsCaseVariantsOnCaseSensitiveDestination(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.a.PutFile("/src/a.txt", []byte("lower"))
	e.a.PutFile("/src/A.txt", []byte("upper"))
	id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/src",
		DestID: "smb-quick:b", DestPath: "/dst", RequestID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.ev.wait(t, id); ev.State != transfer.Completed {
		t.Fatalf("%+v", ev)
	}
	lower, _ := e.b.File("/dst/a.txt")
	upper, _ := e.b.File("/dst/A.txt")
	if string(lower) != "lower" || string(upper) != "upper" {
		t.Fatalf("copied %q and %q", lower, upper)
	}
	e.idle()
}
