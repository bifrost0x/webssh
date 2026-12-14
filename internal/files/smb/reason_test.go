package smb

import (
	"testing"

	"github.com/hirochachacha/go-smb2/v2/x/protocol"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// A share that is write-protected, full or over quota says so in a fixed
// reason; the code of the failure stays as before.
func TestWriteRefusalsCarryTheReason(t *testing.T) {
	for _, c := range []struct {
		status uint32
		code   fault.Code
		reason files.WriteReason
	}{
		{statusMediaWriteProtected, fault.FilePermissionDenied, files.ReasonReadOnly},
		{statusDiskFull, fault.OperationFailed, files.ReasonNoSpace},
		{statusQuotaExceeded, fault.OperationFailed, files.ReasonNoSpace},
		{statusAccessDenied, fault.FilePermissionDenied, ""},
		{statusObjectNameCollision, fault.FileConflict, ""},
	} {
		err := classify(&protocol.ResponseError{Code: c.status}, PhaseFileOperation)
		if !fault.Is(err, c.code) || files.ReasonOf(err) != c.reason {
			t.Errorf("0x%08X: %v, reason %q", c.status, err, files.ReasonOf(err))
		}
		if got := DiagnosticOf(err).NtStatus; got == "" {
			t.Errorf("0x%08X: diagnostic lost", c.status)
		}
	}
}

// A name the share forbids is refused before anything is sent and says
// why; a malformed path does not claim a name problem.
func TestRefusedNameCarriesTheReason(t *testing.T) {
	b := &Backend{}
	for _, p := range []string{"/dir/a:b", "/x*y", "/CON", "/trail.", "/sp "} {
		if _, err := b.parts(p); !fault.Is(err, fault.InvalidRequest) || files.ReasonOf(err) != files.ReasonNameRefused {
			t.Errorf("%q: %v, reason %q", p, err, files.ReasonOf(err))
		}
	}
	for _, p := range []string{"relative", "/a//b", "/a/"} {
		if _, err := b.parts(p); err == nil || files.ReasonOf(err) != "" {
			t.Errorf("%q: %v, reason %q", p, err, files.ReasonOf(err))
		}
	}
}
