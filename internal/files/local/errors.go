package local

import (
	"context"
	"errors"
	"io/fs"

	"golang.org/x/sys/unix"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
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
	msgProtected       = "This folder belongs to WebSSH itself and cannot be used through a local directory."
	msgChecking        = "The local directory is still being checked. Try again in a moment."
	msgUnverified      = "This local directory could not be checked completely, so folders in it cannot be renamed, " +
		"deleted or changed. Ask the administrator to share a narrower directory."
	msgMountsChanged = "The mounts of the server changed and the local directory is being checked again. " +
		"Try again in a moment."
	msgReservedName = "This name is reserved for WebSSH."
	msgHidesUnread  = "WebSSH cannot read a folder inside this one, so it cannot be renamed, deleted or changed " +
		"through the local directory."
	msgBelowUnread = "WebSSH could not read a folder above this one when it checked the local directory, so it cannot be " +
		"renamed, deleted or changed through the local directory."
	msgUncheckable = "WebSSH cannot look into this folder, so it cannot be renamed, deleted or changed " +
		"through the local directory."
)

var (
	errClosed      = fault.New(fault.SourceUnavailable, "")
	errReadOnly    = files.WithReason(fault.New(fault.FilePermissionDenied, msgReadOnly), files.ReasonReadOnly)
	errSpecialFile = fault.New(fault.UnsupportedOperation, msgSpecialFile)
	errMarker      = fault.New(fault.FilePermissionDenied, msgMarkerProtected)
	// errUnverified refuses a change of a folder in a source whose
	// discovery scan was not complete (discover.go).
	errUnverified = refusal(fault.FilePermissionDenied, msgUnverified, "local_unverified")
	// errMountsChanged refuses it while the source is searched again
	// after a change of the mount table (Source.folderChanges).
	errMountsChanged = refusal(fault.FilePermissionDenied, msgMountsChanged, "local_mounts_changed")
	errReservedName  = refusal(fault.FilePermissionDenied, msgReservedName, "local_reserved_name")
	// errHidesUnread refuses a change of a folder that holds a folder the
	// discovery scan could not read (Source.folderChanges).
	errHidesUnread = refusal(fault.FilePermissionDenied, msgHidesUnread, "local_hides_unread")
	// errBelowUnread refuses a change of a folder below one the scan could
	// not read, and a move of a folder there: the scan never searched them.
	errBelowUnread = refusal(fault.FilePermissionDenied, msgBelowUnread, "local_below_unread")
	errUncheckable = refusal(fault.FilePermissionDenied, msgUncheckable, "local_uncheckable")
)

// refusal is a refusal of the local directory with a reason the page
// translates (static/js/file-directory-requests.js), since its message is
// English.
func refusal(code fault.Code, msg, reason string) *fault.Error {
	return &fault.Error{Code: code, Message: msg, Details: map[string]any{"reason": reason}}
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
			return fault.Wrap(fault.FilePermissionDenied, err, "")
		case unix.EROFS:
			e := fault.Wrap(fault.FilePermissionDenied, err, msgFilesystemRO)
			return files.WithReason(e, files.ReasonReadOnly)
		case unix.ENOSPC, unix.EDQUOT:
			e := fault.Wrap(fault.TransferUnavailable, err, msgNoSpace)
			return files.WithReason(e, files.ReasonNoSpace)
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

// mapWriteErr classifies the error of a call that changes the local file
// system: a refused permission there is a refused write. A refused read
// or lookup (mapErr) names no write reason, so a download is never
// explained as a destination that refused to write.
func mapWriteErr(err error) error {
	if errno, ok := errors.AsType[unix.Errno](err); ok && (errno == unix.EACCES || errno == unix.EPERM) {
		if _, classified := fault.From(err); !classified {
			return files.WithReason(fault.Wrap(fault.FilePermissionDenied, err, ""), files.ReasonWriteRefused)
		}
	}
	return mapErr(err)
}

// mapMutationErr classifies the error of the call that makes a change
// visible (create a folder, rename, delete, change bits, publish a
// file). A call that timed out after it started may still complete, so
// its outcome is unknown rather than failed: the page then asks to check
// before trying again.
func mapMutationErr(err error) error {
	if _, ok := errors.AsType[stillRunning](err); ok {
		return fault.Wrap(fault.OutcomeUnknown, err, "")
	}
	return mapWriteErr(err)
}

// isEscape reports the os.Root refusal of a path that leads outside the
// root ("path escapes from parent").
func isEscape(err error) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && pe.Err != nil && pe.Err.Error() == "path escapes from parent"
}
