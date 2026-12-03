package files

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
)

func TestWriteReasonTravelsInTheDetails(t *testing.T) {
	base := fault.New(fault.OperationFailed, "")
	base.Details = map[string]any{"other": 1}
	got := WithReason(base, ReasonNoSpace)
	if ReasonOf(got) != ReasonNoSpace || got.Details["other"] != 1 || got.Code != fault.OperationFailed {
		t.Fatalf("%+v", got)
	}
	if base.Details["reason"] != nil {
		t.Fatal("the original changed")
	}
	if ReasonOf(base) != "" || ReasonOf(nil) != "" {
		t.Fatal("reason without one")
	}
	forged := fault.New(fault.OperationFailed, "")
	forged.Details = map[string]any{"reason": "disk on fire"}
	if ReasonOf(forged) != "" {
		t.Fatal("unknown reason accepted")
	}
}
