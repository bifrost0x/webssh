package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// statvfsReply is the reply of statvfs@openssh.com.
func statvfsReply(bavail, files, favail, flag uint64) []byte {
	var b []byte
	for _, v := range []uint64{4096, 4096, 1 << 20, bavail, bavail, files, favail, favail, 7, flag, 255} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return b
}

// refusingServer refuses to create the staging file with SSH_FX_FAILURE,
// as OpenSSH answers EROFS, ENOSPC and EDQUOT, and answers statvfs with
// state (nil: with SSH_FX_FAILURE).
func refusingServer(state []byte) func(typ byte, id uint32, d *decoder) (byte, []byte) {
	return func(typ byte, _ uint32, d *decoder) (byte, []byte) {
		switch typ {
		case fxpLstat:
			return fxpStatus, statusBody(fxNoSuchFile)
		case fxpExtended:
			if state == nil {
				return fxpStatus, statusBody(fxFailure)
			}
			return fxpExtReply, state
		}
		return fxpStatus, statusBody(fxFailure)
	}
}

// A refused write says why when the server can tell: a read-only file
// system, no space left or a plain refusal. The code stays the same; the
// reason is one of a fixed set.
func TestRefusedWriteCarriesTheReason(t *testing.T) {
	withStatvfs := []string{extPosixRename, extLsetstat, extStatvfs}
	for _, c := range []struct {
		name  string
		exts  []string
		state []byte
		want  files.WriteReason
	}{
		{"read-only", withStatvfs, statvfsReply(100, 1000, 900, stRdonly), files.ReasonReadOnly},
		{"no blocks", withStatvfs, statvfsReply(0, 1000, 900, 0), files.ReasonNoSpace},
		{"no inodes", withStatvfs, statvfsReply(100, 1000, 0, 0), files.ReasonNoSpace},
		{"quota or other", withStatvfs, statvfsReply(100, 1000, 900, 0), files.ReasonWriteRefused},
		{"statvfs fails", withStatvfs, nil, files.ReasonWriteRefused},
		{"short reply", withStatvfs, []byte{1, 2, 3}, files.ReasonWriteRefused},
		{"no extension", nil, nil, files.ReasonWriteRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, srv := newFake(t, Options{}, refusingServer(c.state), c.exts...)
			_, err := b.Write(context.Background(), "/srv/up.bin", bytes.NewReader([]byte("x")), files.WriteOptions{Size: 1})
			wantCode(t, err, fault.OperationFailed)
			if got := files.ReasonOf(err); got != c.want {
				t.Fatalf("reason %q, want %q (requests %s)", got, c.want, srv.requests())
			}
		})
	}
}

// A refusal other than SSH_FX_FAILURE needs no reason and costs no
// statvfs request.
func TestOtherRefusalsAskNothingMore(t *testing.T) {
	b, srv := newFake(t, Options{}, func(typ byte, _ uint32, _ *decoder) (byte, []byte) {
		if typ == fxpLstat {
			return fxpStatus, statusBody(fxNoSuchFile)
		}
		return fxpStatus, statusBody(fxPermissionDenied)
	}, extPosixRename, extStatvfs)
	_, err := b.Write(context.Background(), "/srv/up.bin", bytes.NewReader([]byte("x")), files.WriteOptions{Size: 1})
	wantCode(t, err, fault.FilePermissionDenied)
	if files.ReasonOf(err) != "" || bytes.Contains([]byte(srv.requests()), []byte(extStatvfs)) {
		t.Fatalf("reason %q, requests %s", files.ReasonOf(err), srv.requests())
	}
}
