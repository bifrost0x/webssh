package config

import (
	"testing"
	"time"
)

// Timeouts read as an unbounded number of seconds are capped instead of
// wrapping around time.Duration: a "never" value such as 9999999999
// stays practically unlimited.
func TestUnboundedTimeoutsAreCapped(t *testing.T) {
	read := map[string]func(Config) time.Duration{
		"SESSION_TIMEOUT":          func(c Config) time.Duration { return c.Terminal.SessionTimeout },
		"SFTP_OPERATION_TIMEOUT":   func(c Config) time.Duration { return c.Files.SFTP.OperationTimeout },
		"BACKUP_OPERATION_TIMEOUT": func(c Config) time.Duration { return c.Backup.OperationTimeout },
		"BACKUP_DOWNLOAD_TTL":      func(c Config) time.Duration { return c.Backup.DownloadTTL },
	}
	const limit = maxSeconds * time.Second
	for name, get := range read {
		for raw, want := range map[string]time.Duration{
			"3600":                 time.Hour,
			"4294967296":           limit,
			"9223372037":           limit,
			"9999999999":           limit,
			"18446744074":          limit,
			"99999999999999999999": limit,
		} {
			c, _ := mustLoad(t, map[string]string{name: raw})
			if got := get(c); got != want {
				t.Errorf("%s=%s: %v, want %v", name, raw, got, want)
			}
		}
	}
}
