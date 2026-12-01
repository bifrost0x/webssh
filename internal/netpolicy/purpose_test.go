package netpolicy

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

type recordingAudit struct {
	mu    sync.Mutex
	lines []string
}

func (a *recordingAudit) Security(event string, kv ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lines = append(a.lines, fmt.Sprintf("%s %v %v", event, kv[0], kv[1]))
}

// An address that only SSH_ALLOWED_INTERNAL_NETWORKS admitted is recorded
// in the security audit with the role of the Python release: which hop,
// and whether a terminal, a file connection or an automation run asked.
func TestAllowlistAdmissionRoles(t *testing.T) {
	a := &recordingAudit{}
	p, _, _ := newTestPolicy(t, Config{BlockInternal: true, AllowedInternal: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}, Audit: a})
	ctx := t.Context()
	admit := func(c func(ctxT) ctxT, role Role) {
		t.Helper()
		if _, err := p.Admit(c(ctx), role, "lan.example", 22); err != nil {
			t.Fatal(err)
		}
	}
	admit(func(c ctxT) ctxT { return c }, RoleSSH)
	admit(func(c ctxT) ctxT { return WithHop(c, HopJump) }, RoleSSH)
	admit(func(c ctxT) ctxT { return c }, RoleSOCKS)
	admit(func(c ctxT) ctxT { return WithUse(c, UseFileTransfer) }, RoleSSH)
	admit(func(c ctxT) ctxT { return WithUse(WithHop(c, HopJump), UseAutomation) }, RoleSSH)
	admit(func(c ctxT) ctxT { return WithUse(c, UseAutomation) }, RoleSSH)
	admit(func(c ctxT) ctxT { return c }, RoleSMB)
	if _, err := p.SOCKSDestination(ctx, "lan.example", 22, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.JumpDestination(ctx, "lan.example", 22, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Admit(ctx, RoleSSH, "public.example", 22); err != nil {
		t.Fatal(err)
	}
	var roles []string
	for _, l := range a.lines {
		role, ok := strings.CutPrefix(l, "SSH_INTERNAL_ALLOWLIST_ADMITTED role ")
		if !ok {
			t.Fatalf("line %q", l)
		}
		roles = append(roles, role)
	}
	want := []string{"target", "jump_host", "socks_proxy", "file_transfer", "automation_jump_host", "automation_target", "smb", "socks_target", "jump_host"}
	if !slices.Equal(roles, want) {
		t.Fatalf("roles %q, want %q", roles, want)
	}
}

type ctxT = context.Context
