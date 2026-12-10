package jobs

import (
	"context"
	"time"
)

// Func is the body of a job. It returns when ctx ends; its error is
// logged and shown in the job list, never sent to a browser.
type Func func(ctx context.Context) error

// Spec describes a registered job. A job runs at a fixed interval, one
// run at a time.
type Spec struct {
	// Every runs the job at this interval after the previous run ended
	// (at least one second).
	Every time.Duration
	// Timeout ends one run (no bound when zero; the shutdown grace still
	// applies).
	Timeout time.Duration
	// InMemory keeps the job's state in memory only: its runs are not
	// stored and a stored record is ignored at Start. For a frequent job
	// that guards its own work, so that it does not write on every run.
	InMemory bool
}

// State of a job in the list.
type State string

const (
	Idle    State = "idle"
	Running State = "running"
	Stopped State = "stopped" // after shutdown
)

// Info is one job as the admin operations page lists it.
type Info struct {
	Name    string
	State   State
	Runs    int // runs in progress: 0 or 1
	LastRun time.Time
	LastErr bool // the last run ended with an error
	NextRun time.Time
}

// Limits of the registry.
const (
	// DefaultShutdownGrace is RUNTIME_SHUTDOWN_GRACE_SECONDS (5, at most 30).
	DefaultShutdownGrace = 5 * time.Second
	MaxShutdownGrace     = 30 * time.Second
)
