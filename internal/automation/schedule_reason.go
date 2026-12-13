package automation

import (
	"encoding/json/jsontext"
	"errors"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pyjson"
)

// Reasons why an approval no longer holds, as the list of schedules names
// them. A saved password that no longer fits is named by its fault code.
const (
	reasonWorkflowChanged = "workflow_changed"
	reasonWorkflowDeleted = "workflow_deleted"
	reasonHostChanged     = "host_changed"
	reasonHostDeleted     = "host_deleted"
	reasonKeyChanged      = "key_changed"
	reasonPasswordChanged = "password_changed"
	reasonAccountChanged  = "account_changed"
	reasonPolicyChanged   = "policy_changed"
)

// approvalFault is a preview_changed failure that says what changed and,
// for a host or its key, on which saved host.
type approvalFault struct {
	error
	reason, host string
}

func (e approvalFault) Unwrap() error { return e.error }

func approvalChanged(reason, host string) error {
	return approvalFault{fault.New(fault.PreviewChanged, ""), reason, host}
}

// approvalReason returns the reason and the host of a failed approval.
func approvalReason(err error) (reason, host string) {
	if e, ok := errors.AsType[approvalFault](err); ok {
		return e.reason, e.host
	}
	return string(fault.CodeOf(err)), ""
}

func textOrNull(s string) jsontext.Value {
	if s == "" {
		return jsontext.Value("null")
	}
	return pyjson.String(s)
}
