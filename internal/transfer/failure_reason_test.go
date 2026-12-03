package transfer

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// A write reason belongs to a transfer that writes: a download or a
// folder download that fails with one never tells the page that a
// destination refused to write.
func TestWriteReasonOnlyForWritingTransfers(t *testing.T) {
	err := files.WithReason(fault.New(fault.FilePermissionDenied, ""), files.ReasonWriteRefused)
	for op, want := range map[operation]string{
		opUpload:   "write_refused",
		opCopy:     "write_refused",
		opDownload: "",
		opFolder:   "",
	} {
		if got := failureOf(err, op).Reason; got != want {
			t.Errorf("%s: reason %q, want %q", op, got, want)
		}
	}
}
