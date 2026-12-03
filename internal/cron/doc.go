// Package cron parses the five-field cron expressions of automation
// schedules and computes the next run in an IANA time zone (tier C). The
// grammar and the time rules are those of app/automation_cron.py.
package cron

// Limits of an expression and a zone name.
const (
	MaxExprBytes = 128
	MaxZoneBytes = 128
)
