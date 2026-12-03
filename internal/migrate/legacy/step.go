package legacy

import (
	"context"

	"github.com/bifrost0x/webssh/internal/keyring"
	"github.com/bifrost0x/webssh/internal/store"
)

// Step migrates one entity of the legacy data (an entity ID such as
// E01). The framework calls Read for every registered step, then
// Write for each step inside the staging transaction, then Verify against
// the staged database. Any error stops the whole migration without a
// change to the legacy data or to an active Go database.
type Step interface {
	// Entity is the entity ID, for example "E19".
	Entity() string
	// Version is the step's format version, recorded in the coverage list
	// of the migration record.
	Version() int
	// Read loads and checks the entity from the legacy source. It keeps
	// what Write needs; it never writes.
	Read(ctx context.Context, src *Source) error
	// Write stores the entity through the capability's tables.
	Write(ctx context.Context, tx *store.Tx, seal Sealer) error
	// Verify reads the staged data back and compares it with what Read
	// loaded, secrets included (opened, compared, discarded).
	Verify(ctx context.Context, tx *store.Tx, open Opener) error
	// Report summarizes the step without secret values.
	Report() StepReport
}

// StepReport is one entry of the migration report. It never holds a
// secret value, a plaintext, a hash or a token.
type StepReport struct {
	Entity  string `json:"entity"`
	Version int    `json:"version"`
	Read    int    `json:"read"`
	Written int    `json:"written"`
	// Notes are safe, user-facing remarks (for example a profile field
	// kept verbatim in legacy_extra).
	Notes []string `json:"notes,omitzero"`
	// Flagged are records migrated with a mark (FLAG).
	Flagged []Flag `json:"flagged,omitzero"`
	// KeptInPlace are legacy paths left where they are (KEEP-IN-PLACE).
	KeptInPlace []KeptPath `json:"kept_in_place,omitzero"`
	// Discarded counts runtime records not imported (DISCARD).
	Discarded int `json:"discarded,omitzero"`
	// Settings are settings written from the previous behaviour.
	Settings []MaterialisedSetting `json:"materialised_settings,omitzero"`
	// Warnings are shown to administrators after the upgrade.
	Warnings []Warning `json:"warnings,omitzero"`
	// UserActions are things users must do themselves, such as importing
	// the legacy automation vault.
	UserActions []UserAction `json:"pending_user_actions,omitzero"`

	// accountNote is a note of an account step with one %d for the
	// number of accounts it covers; accounts is that account's share (0
	// or 1). The run writes it into Notes once all accounts are done.
	accountNote string
	accounts    int
}

// Flag marks one migrated record.
type Flag struct {
	UserID int64  `json:"user_id,omitzero"`
	ID     string `json:"id,omitzero"`
	Reason string `json:"reason"`
}

// KeptPath is a legacy path the migration leaves in place, relative to
// DATA_DIR.
type KeptPath struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Files  int    `json:"files,omitzero"`
	Bytes  int64  `json:"bytes,omitzero"`
}

// MaterialisedSetting is a setting written from the previous behaviour.
type MaterialisedSetting struct {
	Setting  string `json:"setting"`
	Value    string `json:"value"`
	Rule     string `json:"rule"`
	Evidence string `json:"evidence"`
}

// Warning is a notice for administrators.
type Warning struct {
	Code    string `json:"code"`
	UserID  int64  `json:"user_id,omitzero"`
	Count   int    `json:"count,omitzero"`
	Message string `json:"message"`
}

// UserAction is something one user must do after the upgrade.
type UserAction struct {
	UserID int64  `json:"user_id"`
	Action string `json:"action"`
}

// Pending is an entity a build left in place for a later release, with the
// area that migrates it and the number of records found. Release builds
// migrate every entity: the report and the record keep the empty list for
// their format, and a purge still refuses a record that names one with
// records.
type Pending struct {
	Entity string `json:"entity"`
	Phase  string `json:"phase"`
	Count  int    `json:"count"`
}

// Sealer encrypts a secret for the record it belongs to (*keyring.Ring).
type Sealer interface {
	Seal(p keyring.Purpose, ad keyring.AAD, plain []byte) ([]byte, error)
}

// Opener decrypts a sealed secret (*keyring.Ring).
type Opener interface {
	Open(p keyring.Purpose, ad keyring.AAD, sealed []byte) ([]byte, error)
}
