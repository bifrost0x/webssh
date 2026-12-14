package transfer

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// operation names the kind of transfer a failure belongs to; it chooses
// the text of a permission failure (app/transfer_errors.py).
type operation string

const (
	opUpload   operation = "upload"
	opDownload operation = "download"
	opFolder   operation = "folder_download"
	opCopy     operation = "remote_transfer"
)

// publicCodes are the codes a transfer reports; every other failure is
// TRANSFER_UNAVAILABLE, so no backend detail reaches the page.
var publicMessages = map[fault.Code]string{
	fault.FileConflict:             "A file or folder already exists at the destination.",
	fault.FileNotFound:             "The requested file or folder was not found.",
	fault.ShareUnavailable:         "The SMB share is unavailable.",
	fault.FileTimeout:              "The file operation timed out.",
	fault.SourceUnavailable:        "The file source is no longer available. Reconnect and try again.",
	fault.SourceChanged:            "The source changed during the transfer. Try again.",
	fault.LimitExceeded:            "The transfer exceeds the configured limit.",
	fault.FileCancelled:            "The transfer was cancelled.",
	fault.AtomicReplaceUnavailable: "Safe overwrite is unavailable for this destination.",
	fault.TransferUnavailable:      "The transfer could not be completed.",
	fault.FilePermissionDenied:     "Permission denied for this file operation.",
}

func permissionMessage(op operation) string {
	switch op {
	case opUpload:
		return "No write permission for the destination."
	case opDownload, opFolder:
		return "No read permission for the source."
	}
	return publicMessages[fault.FilePermissionDenied]
}

// failureOf classifies err for the page. A context error counts as a
// cancellation, except a deadline, which is a timeout.
func failureOf(err error, op operation) Failure {
	code := fault.TransferUnavailable
	switch fe, ok := fault.From(err); {
	case ok:
		if _, public := publicMessages[fe.Code]; public {
			code = fe.Code
		}
	case errors.Is(err, context.DeadlineExceeded):
		code = fault.FileTimeout
	case errors.Is(err, context.Canceled):
		code = fault.FileCancelled
	}
	f := newFailure(code, op)
	// A write reason explains a transfer that writes; a download only
	// reads, whatever reason a backend attached.
	writes := op == opUpload || op == opCopy
	if r := files.ReasonOf(err); r != "" && writes && (code == fault.TransferUnavailable || code == fault.FilePermissionDenied) {
		f.Reason = string(r)
	}
	if ne, ok := errors.AsType[*nameError](err); ok && op == opCopy {
		if rel, shown := showablePath(ne.rel); shown {
			f.LinkPath = rel
		}
	}
	if _, ok := errors.AsType[*caseError](err); ok && op == opCopy && code == fault.FileConflict {
		f.Reason = ReasonCaseCollision
	}
	if op == opCopy && code == fault.TransferUnavailable && fault.DetailsOf(err)["reason"] == ReasonOverlap {
		f.Reason = ReasonOverlap
	}
	if le, ok := errors.AsType[*linkError](err); ok && op == opFolder && code == fault.TransferUnavailable {
		if rel, shown := showablePath(le.rel); shown {
			f.LinkPath, f.Message = rel, "Folder downloads do not include symbolic links: "+rel
		}
	}
	if se, ok := errors.AsType[*specialError](err); ok && op == opFolder && code == fault.TransferUnavailable {
		if rel, shown := showablePath(se.rel); shown {
			f.LinkPath, f.Reason = rel, ReasonSpecialFile
			f.Message = "Folder downloads include only regular files and folders: " + rel
		}
	}
	return f
}

// maxShownPath bounds the link path a failure carries.
const maxShownPath = 512

// showablePath reports whether rel, a name from the remote server, can be
// shown as it is: valid UTF-8, bounded, without control or format
// characters (which could hide or reorder the text around it).
func showablePath(rel string) (string, bool) {
	if rel == "" || len(rel) > maxShownPath || !utf8.ValidString(rel) {
		return "", false
	}
	if strings.ContainsFunc(rel, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return "", false
	}
	return rel, true
}

func newFailure(code fault.Code, op operation) Failure {
	msg := publicMessages[code]
	if code == fault.FilePermissionDenied {
		msg = permissionMessage(op)
	}
	return Failure{Code: code, Message: msg}
}

// limitFailure is LIMIT_EXCEEDED with the limit the page can explain.
func limitFailure(kind LimitKind, limit, actual int64) Failure {
	f := newFailure(fault.LimitExceeded, "")
	f.LimitKind, f.LimitBytes, f.ActualBytes = kind, limit, actual
	return f
}

// budgetLimit names the byte limit of a folder download or a host-to-host
// copy that its budget refused, so the page can say which limit it was;
// the member and depth limits carry no size and stay unnamed.
func budgetLimit(f Failure, err error, kind LimitKind, limit int64) Failure {
	if f.Code != fault.LimitExceeded || f.LimitKind != "" {
		return f
	}
	if over, ok := errors.AsType[*overBudget](err); ok {
		f.LimitKind, f.LimitBytes, f.ActualBytes = kind, limit, over.need
	} else if byteBudgetRefused(err) {
		f.LimitKind, f.LimitBytes, f.ActualBytes = kind, limit, -1
	}
	return f
}

// byteBudgetRefused reports whether err is the byte limit of a budget
// (errLimit itself; errors.Is would match every LIMIT_EXCEEDED).
func byteBudgetRefused(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if err == errLimit { //nolint:errorlint // identity of the sentinel, not its code
			return true
		}
	}
	return false
}

// text is the message of f, or the default text of its code.
func (f Failure) text() string {
	if f.Message != "" {
		return f.Message
	}
	return publicMessages[f.Code]
}

// body is the public JSON of f (TransferFailure.to_public_dict).
func (f Failure) body() map[string]any {
	out := map[string]any{"error_code": string(f.Code), "error": f.text(), "retryable": f.Retryable()}
	if f.LimitKind != "" {
		out["limit_kind"] = string(f.LimitKind)
		out["limit_bytes"] = f.LimitBytes
		if f.ActualBytes >= 0 {
			out["actual_bytes"] = f.ActualBytes
		}
	}
	if f.LinkPath != "" {
		out["link_path"] = f.LinkPath
	}
	if f.Reason != "" {
		out["reason"] = f.Reason
	}
	return out
}

// status is the HTTP status of f: that of its code, 411 for an upload
// without a length.
func (f Failure) status() int {
	if f.Reason == ReasonLengthRequired {
		return 411
	}
	return f.Code.HTTPStatus()
}

// asFault is f as the error of a realtime request: the code, the text and
// the remaining members in the details.
func (f Failure) asFault() *fault.Error {
	e := fault.New(f.Code, f.text())
	e.Details = map[string]any{"retryable": f.Retryable()}
	if f.LimitKind != "" {
		e.Details["limit_kind"] = string(f.LimitKind)
		e.Details["limit_bytes"] = f.LimitBytes
		if f.ActualBytes >= 0 {
			e.Details["actual_bytes"] = f.ActualBytes
		}
	}
	if f.LinkPath != "" {
		e.Details["link_path"] = f.LinkPath
	}
	if f.Reason != "" {
		e.Details["reason"] = f.Reason
	}
	return e
}

// Causes of a cancellation, so the failure tells why the transfer ended.
var (
	errCancelled = fault.New(fault.FileCancelled, "")
	errRevoked   = fault.New(fault.SourceUnavailable, "")
)

// endedBy returns the failure of a transfer whose context ended: the cause
// it was cancelled with, else the classification of err.
func endedBy(ctx context.Context, err error, op operation) Failure {
	if cause := context.Cause(ctx); cause != nil && ctx.Err() != nil {
		if fe, ok := fault.From(cause); ok {
			return newFailure(fe.Code, op)
		}
	}
	return failureOf(err, op)
}
