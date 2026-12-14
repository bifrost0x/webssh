package transfer_test

import (
	"net/http"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// A destination that refuses the file names the reason: the code stays
// TRANSFER_UNAVAILABLE and the reason is one of a fixed set, in the
// answer of the upload and in the event of the transfer.
func TestUploadRefusalNamesTheReason(t *testing.T) {
	t.Parallel()
	for _, reason := range []files.WriteReason{files.ReasonReadOnly, files.ReasonNoSpace, files.ReasonWriteRefused, files.ReasonNameRefused} {
		e := newEnv(t)
		e.b.Fail = func(op, _ string) error {
			if op == "write" {
				return files.WithReason(fault.New(fault.OperationFailed, ""), reason)
			}
			return nil
		}
		pr := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Upload, Path: "/up.txt"})
		r := e.do(e.owner, http.MethodPost, pr.URL, body([]byte("abc")), 3)
		got := failureBody(t, r)
		if r.Code != 500 || got["error_code"] != "TRANSFER_UNAVAILABLE" || got["reason"] != string(reason) {
			t.Fatalf("%s: %d %v", reason, r.Code, got)
		}
		if ev := e.ev.wait(t, pr.TransferID); ev.Failure == nil || ev.Failure.Reason != string(reason) {
			t.Fatalf("%s: finished %+v", reason, ev)
		}
		e.idle()
	}
}

// A reason in the details of an error that is not a write refusal never
// reaches the page.
func TestUnknownReasonIsDropped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.b.Fail = func(op, _ string) error {
		if op == "write" {
			f := fault.New(fault.OperationFailed, "")
			f.Details = map[string]any{"reason": "/etc/shadow is busy"}
			return f
		}
		return nil
	}
	pr := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Upload, Path: "/up.txt"})
	got := failureBody(t, e.do(e.owner, http.MethodPost, pr.URL, body([]byte("abc")), 3))
	if _, ok := got["reason"]; ok || got["error_code"] != "TRANSFER_UNAVAILABLE" {
		t.Fatalf("%v", got)
	}
	e.idle()
}

// An upload without a Content-Length is not "too large": it is refused
// with 411 and the reason length_required, before the destination is
// touched.
func TestUploadWithoutLengthIsLengthRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pr := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Upload, Path: "/up.txt"})
	r := e.do(e.owner, http.MethodPost, pr.URL, body([]byte("abc")), -1)
	got := failureBody(t, r)
	if r.Code != http.StatusLengthRequired || got["error_code"] != "TRANSFER_UNAVAILABLE" || got["reason"] != "length_required" {
		t.Fatalf("%d %v", r.Code, got)
	}
	if _, ok := got["limit_kind"]; ok {
		t.Fatalf("reported as a limit: %v", got)
	}
	if _, ok := e.b.File("/up.txt"); ok {
		t.Fatal("file written")
	}
	e.idle()
}

// A preparation refused because the user's transfers are all in use says
// so; every other refusal stays the same plain TRANSFER_UNAVAILABLE.
func TestPrepareNamesAFullTransferQuota(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.a.PutFile("/f", []byte("x"))
	rq := transfer.PrepareRequest{SourceID: "sftp-session:a", Direction: transfer.Download, Path: "/f"}
	for range 2 {
		e.prepare(rq)
	}
	_, err := e.m.Prepare(t.Context(), e.caller(), rq)
	if !fault.Is(err, fault.TransferUnavailable) || fault.DetailsOf(err)["reason"] != "transfer_quota" {
		t.Fatalf("%v %v", err, fault.DetailsOf(err))
	}
	_, err = e.m.Prepare(t.Context(), e.caller(), transfer.PrepareRequest{SourceID: "sftp-session:x", Direction: transfer.Download, Path: "/f"})
	if !fault.Is(err, fault.TransferUnavailable) || fault.DetailsOf(err) != nil {
		t.Fatalf("unknown source: %v %v", err, fault.DetailsOf(err))
	}
}
