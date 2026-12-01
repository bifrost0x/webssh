package netpolicy

import "context"

// Use names what an outbound connection serves. Together with the hop it
// names the role in the record of an address that only
// SSH_ALLOWED_INTERNAL_NETWORKS admitted, as app/network_policy.py
// (audit_internal_allowlist_use) wrote it. It never changes a decision.
type Use string

// Uses of outbound connections; the zero value is an interactive terminal.
const (
	UseTerminal     Use = ""
	UseFileTransfer Use = "file_transfer"
	UseAutomation   Use = "automation"
)

// Hops of a connection, in the words of the Python release.
const (
	HopTarget      = "target"
	HopJump        = "jump_host"
	HopSOCKSProxy  = "socks_proxy"
	HopSOCKSTarget = "socks_target"
)

type useKey struct{}

type hopKey struct{}

// WithUse returns a context whose admissions are recorded for use u.
func WithUse(ctx context.Context, u Use) context.Context {
	return context.WithValue(ctx, useKey{}, u)
}

// WithHop returns a context whose admissions are recorded for hop.
func WithHop(ctx context.Context, hop string) context.Context {
	return context.WithValue(ctx, hopKey{}, hop)
}

// admissionRole is the role written for an admission by role in ctx:
// target, jump_host, socks_proxy, socks_target, file_transfer,
// automation_target or automation_jump_host, and smb or probe for the
// connections the Python release did not record.
func admissionRole(ctx context.Context, role Role) string {
	hop, _ := ctx.Value(hopKey{}).(string)
	if hop == "" {
		switch role {
		case RoleSSH:
			hop = HopTarget
		case RoleSOCKS:
			hop = HopSOCKSProxy
		default:
			return string(role)
		}
	}
	use, _ := ctx.Value(useKey{}).(Use)
	switch {
	case use == UseAutomation && (hop == HopTarget || hop == HopJump):
		return "automation_" + hop
	case use == UseFileTransfer && hop == HopTarget:
		return string(UseFileTransfer)
	}
	return hop
}
