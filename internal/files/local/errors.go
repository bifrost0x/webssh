package local

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io/fs"

	"github.com/bifrost0x/webssh/internal/fault"
)

// Safe messages of the backend. Paths and system error texts never reach
// a message; the cause stays in the error for the server log.
const (
	msgReadOnly        = "This local directory is read-only."
	msgFilesystemRO    = "The local directory is mounted read-only."
	msgNoSpace         = "There is not enough space in the local directory."
	msgNotResponding   = "The local directory does not respond."
	msgSpecialFile     = "Only regular files and folders can be used in a local directory."
	msgMarkerProtected = "The marker file of the local directory cannot be changed."
	msgMemberLimit     = "Directory exceeds configured member limit"
	msgDepthLimit      = "Maximum directory depth exceeded"
	msgFileChanged     = "The file changed in the local directory. Reopen it before saving."
	msgSpecialBits     = "Editing files with special permission bits is not supported."
	msgNotEmpty        = "The folder is not empty."
)

// Reasons of a refused write, a fixed set the page translates; never a
// system text.
const (
	reasonReadOnly     = "read_only"
	reasonNoSpace      = "no_space"
	reasonWriteRefused = "write_refused"
)

var (
	errClosed      = fault.New(fault.SourceUnavailable, "")
	errReadOnly    = withReason(fault.New(fault.FilePermissionDenied, msgReadOnly), reasonReadOnly)
	errSpecialFile = fault.New(fault.UnsupportedOperation, msgSpecialFile)
	errMarker      = fault.New(fault.FilePermissionDenied, msgMarkerProtected)
)

func withReason(e *fault.Error, reason string) *fault.Error {
	e.Details = map[string]any{"reason": reason}
	return e
}

// mapErr classifies a system error of the local file system.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := fault.From(err); ok {
		return err
	}
	if errno, ok := errors.AsType[unix.Errno](err); ok {
		switch errno {
		case unix.ENOENT, unix.ENOTDIR:
			return fault.Wrap(fault.FileNotFound, err, "")
		case unix.EEXIST:
			return fault.Wrap(fault.FileConflict, err, "")
		case unix.ENOTEMPTY:
			return fault.Wrap(fault.FileConflict, err, msgNotEmpty)
		case unix.EACCES, unix.EPERM:
			e := fault.Wrap(fault.FilePermissionDenied, err, "")
			return withReason(e, reasonWriteRefused)
		case unix.EROFS:
			e := fault.Wrap(fault.FilePermissionDenied, err, msgFilesystemRO)
			return withReason(e, reasonReadOnly)
		case unix.ENOSPC, unix.EDQUOT:
			e := fault.Wrap(fault.TransferUnavailable, err, msgNoSpace)
			return withReason(e, reasonNoSpace)
		case unix.ELOOP:
			// O_NOFOLLOW met a link where a file or folder was expected.
			return fault.Wrap(fault.UnsupportedOperation, err, "")
		case unix.EXDEV:
			return fault.Wrap(fault.UnsupportedOperation, err, "")
		case unix.ENAMETOOLONG, unix.EINVAL:
			return fault.Wrap(fault.InvalidRequest, err, "The path is invalid.")
		case unix.EISDIR:
			return fault.Wrap(fault.FileConflict, err, "")
		case unix.ESTALE, unix.EIO, unix.ENOTCONN, unix.EHOSTDOWN, unix.ETIMEDOUT:
			return fault.Wrap(fault.SourceUnavailable, err, msgNotResponding)
		}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fault.Wrap(fault.FileNotFound, err, "")
	case errors.Is(err, fs.ErrExist):
		return fault.Wrap(fault.FileConflict, err, "")
	case errors.Is(err, fs.ErrPermission):
		return fault.Wrap(fault.FilePermissionDenied, err, "")
	case errors.Is(err, context.Canceled):
		return fault.Wrap(fault.FileCancelled, err, "")
	case errors.Is(err, context.DeadlineExceeded):
		return fault.Wrap(fault.FileTimeout, err, "")
	case isEscape(err):
		// os.Root refused a path that leaves the directory: the page
		// learns no more than for a path that does not exist.
		return fault.Wrap(fault.FileNotFound, err, "")
	}
	return fault.Wrap(fault.OperationFailed, err, "")
}

// isEscape reports the os.Root refusal of a path that leads outside the
// root ("path escapes from parent").
func isEscape(err error) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && pe.Err != nil && pe.Err.Error() == "path escapes from parent"
}
