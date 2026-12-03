package commands

import "context"

// StepType is the kind of a command set step.
type StepType string

const (
	StepInline  StepType = "inline"  // the step holds the command text
	StepLibrary StepType = "library" // the step refers to a command of the library
	StepArgv    StepType = "argv"    // argv with {{name}} placeholders; parameterised sets only
)

// Limits of commands and sets (app/command_storage_policy.py,
// app/command_parameters.py; configurable values are defaults).
const (
	MaxCommandNameBytes    = 512
	MaxCommandBytes        = 16 << 10
	MaxOSEntries           = 16 // COMMAND_OS_MAX_ENTRIES
	MaxSetNameRunes        = 128
	MaxCommands            = 500 // COMMAND_MAX_RECORDS
	MaxSets                = 500 // COMMAND_SET_MAX_RECORDS
	MaxSetSteps            = 64  // COMMAND_SET_MAX_STEPS
	MaxParameters          = 20
	MaxArgvSteps           = 50
	MaxArgvArgs            = 64
	MaxArgRunes            = 1024
	MaxTemplateRunes       = 4096
	MaxResolvedRunes       = 4096 // normalize_startup_commands
	MaxReferencedSetsShown = 20
)

// Usage is one record that refers to a command or a set; delete answers
// fault.InUse with the usages in details.
type Usage struct {
	ID   string
	Name string
	Type string // "profile", "command_set"
}

// References reports the records of other capabilities that refer to a
// set or a command (provided in cmd/webssh by an adapter over
// internal/hosts: profiles with command_set_id or command_id). Host
// context references do not block a delete; they are checked when the
// host context is saved.
type References interface {
	SetUsages(ctx context.Context, userID int64, setID string) ([]Usage, error)
	CommandUsages(ctx context.Context, userID int64, commandID string) ([]Usage, error)
}
