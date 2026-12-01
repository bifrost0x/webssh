package main

import (
	"maps"
	"testing"
)

// Every start applies AUTOMATION_ENABLED: a change since the last start
// revokes the approvals bound to the automation revision.
func TestStartAppliesAutomationEnvironment(t *testing.T) {
	env := backupEnv(t)
	revision := func(value string) (bool, string) {
		t.Helper()
		e := maps.Clone(env)
		e["AUTOMATION_ENABLED"] = value
		sys, _, stop := openEnv(t, e)
		defer stop()
		a, err := sys.settings.App(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return a.AutomationEnabled, a.AutomationRevision
	}
	on, first := revision("true")
	if again, same := revision("true"); !on || !again || same != first {
		t.Fatalf("unchanged environment: %v %q %q", on, first, same)
	}
	if off, changed := revision("false"); off || changed == first || changed == "" {
		t.Fatalf("disabled: %v %q", off, changed)
	}
}

// A PROXY_JUMP_REMOTE_DNS_ALLOWLIST that 3.3 accepted (capitals, a final
// dot, an IP address) does not stop the start.
func TestStartWithJumpRemoteDNSAllowlistOf33(t *testing.T) {
	env := backupEnv(t)
	env["BLOCK_INTERNAL_SSH"] = "true"
	env["PROXY_JUMP_REMOTE_DNS_ALLOWLIST"] = "Bastion.Example.,10.0.0.5,Café.example"
	sys, _, stop := openEnv(t, env)
	defer stop()
	if sys.policy == nil {
		t.Fatal("no network policy")
	}
}
