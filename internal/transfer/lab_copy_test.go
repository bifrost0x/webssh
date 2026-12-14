//go:build lab

package transfer_test

import (
	"crypto/sha256"
	"fmt"
	"github.com/bifrost0x/webssh/internal/files"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// A folder copied onto its parent on OpenSSH is refused before anything is
// written; the server's listing order would otherwise put nested files
// onto their twins before those are read.
func TestLabCopyOntoAncestorIsRefused(t *testing.T) {
	e, backends := labEnv(t, transfer.DefaultLimits)
	b := backends["sftp-quick:lab"]
	dir := workdir(t, b)
	for _, d := range []string{"/b", "/b/b"} {
		if err := b.Mkdir(t.Context(), dir+d); err != nil {
			t.Fatal(err)
		}
	}
	const n = 8
	for i := range n {
		labWrite(t, b, fmt.Sprintf("%s/b/f%d", dir, i), fmt.Appendf(nil, "original %d", i))
		labWrite(t, b, fmt.Sprintf("%s/b/b/f%d", dir, i), fmt.Appendf(nil, "nested %d", i))
	}
	_, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-quick:lab", SourcePath: dir + "/b",
		DestID: "sftp-quick:lab", DestPath: dir, RequestID: "r", Policy: transfer.ConflictReplace})
	if !fault.Is(err, fault.InvalidRequest) {
		t.Fatalf("copy onto the parent: %v", err)
	}
	for i := range n {
		if got := labHash(t, b, fmt.Sprintf("%s/b/f%d", dir, i)); got != sha256.Sum256(fmt.Appendf(nil, "original %d", i)) {
			t.Fatalf("f%d changed", i)
		}
	}
	if names := labNames(t, b, dir); len(names) != 1 {
		t.Fatalf("the refused copy wrote %v", names)
	}
	e.idle()
}

// Names that differ only in case on SFTP collide on a Samba share; the
// copy fails before anything is written, whatever the conflict policy.
func TestLabCopyCaseCollisionToSMB(t *testing.T) {
	for _, policy := range []transfer.ConflictPolicy{transfer.ConflictError, transfer.ConflictReplace} {
		t.Run(string(policy), func(t *testing.T) {
			e, backends := labEnv(t, transfer.DefaultLimits)
			sftpB, smbB := backends["sftp-quick:lab"], backends["smb-quick:lab"]
			src, dst := workdir(t, sftpB), workdir(t, smbB)
			if err := sftpB.Mkdir(t.Context(), src+"/tree"); err != nil {
				t.Fatal(err)
			}
			labWrite(t, sftpB, src+"/tree/a.txt", []byte("lower"))
			labWrite(t, sftpB, src+"/tree/A.txt", []byte("UPPER"))
			id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-quick:lab", SourcePath: src + "/tree",
				DestID: "smb-quick:lab", DestPath: dst + "/tree", RequestID: "r", Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			ev := e.ev.wait(t, id)
			if ev.State != transfer.Failed || ev.Failure == nil || ev.Failure.Reason != transfer.ReasonCaseCollision {
				t.Fatalf("%+v %+v", ev, ev.Failure)
			}
			if names := labNames(t, smbB, dst); len(names) != 0 {
				t.Fatalf("the refused copy wrote %v", names)
			}
			e.idle()
		})
	}
}

// A Linux name the share forbids (a timestamp with colons) stops a folder
// copy to Samba before anything is written, and the failure names it.
func TestLabCopyRefusedNameToSMB(t *testing.T) {
	e, backends := labEnv(t, transfer.DefaultLimits)
	sftpB, smbB := backends["sftp-quick:lab"], backends["smb-quick:lab"]
	src, dst := workdir(t, sftpB), workdir(t, smbB)
	if err := sftpB.Mkdir(t.Context(), src+"/tree"); err != nil {
		t.Fatal(err)
	}
	labWrite(t, sftpB, src+"/tree/a.txt", []byte("fine"))
	labWrite(t, sftpB, src+"/tree/12:30.log", []byte("colon"))
	id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-quick:lab", SourcePath: src + "/tree",
		DestID: "smb-quick:lab", DestPath: dst + "/tree", RequestID: "r", Policy: transfer.ConflictError})
	if err != nil {
		t.Fatal(err)
	}
	ev := e.ev.wait(t, id)
	if ev.State != transfer.Failed || ev.Failure == nil || ev.Failure.Reason != string(files.ReasonNameRefused) || ev.Failure.LinkPath != "12:30.log" {
		t.Fatalf("%+v %+v", ev, ev.Failure)
	}
	if names := labNames(t, smbB, dst); len(names) != 0 {
		t.Fatalf("the refused copy wrote %v", names)
	}
	e.idle()
}
