package config

import "testing"

func TestAutomationMaxParallelHosts(t *testing.T) {
	c, _ := mustLoad(t, nil)
	if c.Features.AutomationMaxParallelHosts != 4 {
		t.Errorf("default %d, want 4", c.Features.AutomationMaxParallelHosts)
	}
	for raw, want := range map[string]int{"1": 1, " 8 ": 8, "16": 16} {
		c, _ := mustLoad(t, map[string]string{"AUTOMATION_MAX_PARALLEL_HOSTS": raw})
		if c.Features.AutomationMaxParallelHosts != want {
			t.Errorf("%q: %d, want %d", raw, c.Features.AutomationMaxParallelHosts, want)
		}
	}
}

func TestAutomationDetachedSteps(t *testing.T) {
	if c, _ := mustLoad(t, nil); !c.Features.AutomationDetachedSteps {
		t.Error("detached steps are off by default")
	}
	if c, _ := mustLoad(t, map[string]string{"AUTOMATION_DETACHED_STEPS": "false"}); c.Features.AutomationDetachedSteps {
		t.Error("AUTOMATION_DETACHED_STEPS=false did not turn them off")
	}
}

// A value that is not a whole number from 1 to 16 stops the start.
func TestAutomationMaxParallelHostsRejectsInvalidValues(t *testing.T) {
	for _, raw := range []string{"0", "-1", "17", "1.5", "four", "99999999999999999999"} {
		if err := loadErr(t, map[string]string{"AUTOMATION_MAX_PARALLEL_HOSTS": raw}); err.Variable != "AUTOMATION_MAX_PARALLEL_HOSTS" {
			t.Errorf("%q: error for %q: %v", raw, err.Variable, err)
		}
	}
}
