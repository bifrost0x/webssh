package config

import "testing"

func TestQuotaLimits(t *testing.T) {
	c, _ := mustLoad(t, nil)
	want := map[string]QuotaLimit{
		"ssh_session": {10, 5}, "quick_connection": {30, 10}, "transfer": {8, 2},
		"temp_bytes": {10 << 30, 5 << 30}, "background_job": {4, 1},
	}
	if len(c.Quotas) != len(want) {
		t.Fatalf("quotas %v", c.Quotas)
	}
	for k, v := range want {
		if c.Quotas[k] != v {
			t.Errorf("%s: %+v, want %+v", k, c.Quotas[k], v)
		}
	}
	c, _ = mustLoad(t, map[string]string{
		"QUOTA_TRANSFER_GLOBAL": "99999999999999999999999", "QUOTA_TRANSFER_PER_USER": "99999999999999999999998",
		"QUOTA_TEMP_BYTES_GLOBAL": "99999999999999999999999", "QUOTA_TEMP_BYTES_PER_USER": "99999999999999999999999",
	})
	const top = 1<<63 - 1
	if got := c.Quotas["transfer"]; got != (QuotaLimit{top, top - 1}) {
		t.Errorf("saturated transfer %+v", got)
	}
	if got := c.Quotas["temp_bytes"]; got != (QuotaLimit{top, top}) {
		t.Errorf("saturated temp_bytes %+v", got)
	}
}

// The default for one user stays below a global limit set by the operator.
func TestQuickConnectionDefaultBelowGlobal(t *testing.T) {
	for global, perUser := range map[string]int64{"4": 3, "5": 4, "10": 9, "11": 10, "40": 10} {
		c, _ := mustLoad(t, map[string]string{"QUOTA_QUICK_CONNECTION_GLOBAL": global})
		if got := c.Quotas["quick_connection"].PerUser; got != perUser {
			t.Errorf("global %s: per user %d, want %d", global, got, perUser)
		}
	}
}
