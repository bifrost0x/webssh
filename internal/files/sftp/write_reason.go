package sftp

import (
	"context"
	"errors"
	"path"

	pkgsftp "github.com/pkg/sftp"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// explainRefusal adds a files.WriteReason to a write the server refused
// with SSH_FX_FAILURE. OpenSSH answers a read-only file system, a full
// disk and an exhausted quota all with that status, so the backend asks
// statvfs@openssh.com about the destination folder once: read-only, no
// space or inodes left, or else a refusal it cannot name (a quota looks
// like that). The answer never carries text of the server.
func (b *Backend) explainRefusal(ctx context.Context, j *writeJob, err error) error {
	fe, ok := fault.From(err)
	if !ok || fe.Code != fault.OperationFailed || !failureStatus(err) {
		return err
	}
	reason := files.ReasonWriteRefused
	dir := j.parent
	if dir == "" {
		dir = path.Dir(j.target)
	}
	if _, ok := b.r.extensions()[extStatvfs]; ok && b.r.cause() == nil {
		rctx, cancel := b.request(context.WithoutCancel(ctx), false)
		st, serr := b.w.statvfs(rctx, dir)
		cancel()
		switch {
		case serr != nil:
		case st.readOnly:
			reason = files.ReasonReadOnly
		case st.full:
			reason = files.ReasonNoSpace
		}
	}
	return files.WithReason(fe, reason)
}

// failureStatus reports an SSH_FX_FAILURE answer of the server.
func failureStatus(err error) bool {
	if se, ok := errors.AsType[*statusError](err); ok {
		return se.code == fxFailure
	}
	if se, ok := errors.AsType[*pkgsftp.StatusError](err); ok {
		return se.Code == fxFailure
	}
	return false
}
