package config

import (
	"testing"
	"time"
)

func TestDetachedTimeout(t *testing.T) {
	c, _ := mustLoad(t, nil)
	if c.Terminal.DetachedTimeout != 24*time.Hour {
		t.Errorf("default %v, want 24h", c.Terminal.DetachedTimeout)
	}
	for raw, want := range map[string]time.Duration{"0": 0, "60": time.Minute, " 3600 ": time.Hour, "2592000": 30 * 24 * time.Hour} {
		c, _ := mustLoad(t, map[string]string{"SESSION_DETACHED_TIMEOUT_SECONDS": raw})
		if c.Terminal.DetachedTimeout != want {
			t.Errorf("%q: %v, want %v", raw, c.Terminal.DetachedTimeout, want)
		}
	}
}

// A value that is not a whole number from 0 to 30 days stops the start.
func TestDetachedTimeoutRejectsInvalidValues(t *testing.T) {
	for _, raw := range []string{"-1", "2592001", "1.5", "abc", "1e3", "99999999999999999999"} {
		if err := loadErr(t, map[string]string{"SESSION_DETACHED_TIMEOUT_SECONDS": raw}); err.Variable != "SESSION_DETACHED_TIMEOUT_SECONDS" {
			t.Errorf("%q: error for %q: %v", raw, err.Variable, err)
		}
	}
}
