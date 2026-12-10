package protocol

import (
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/fault"
)

// SettingsTheme sets the user's theme (as today: set_theme).
type SettingsTheme struct {
	Theme string `json:"theme"`
}

// SettingsConfirmClose sets confirm_session_close.
type SettingsConfirmClose struct {
	Enabled bool `json:"enabled"`
}

// SettingsDisconnectAction sets disconnect_session_action.
type SettingsDisconnectAction struct {
	Action string `json:"action"`
}

// MaxNoteRunes bounds a note (Python: 100000 characters).
const MaxNoteRunes = 100_000

// NotesSave stores the user's note without a host (as today:
// save_notepad). Notes of saved hosts use the same model but are not
// part of schema v1. Revision, when set, is the revision the page last
// read or stored; a save against a newer note fails with EDIT_CONFLICT.
// Without it the note is replaced unconditionally, as pages loaded before
// the member existed expect.
type NotesSave struct {
	Text     string `json:"text"`
	Revision *int64 `json:"revision,omitzero"`
}

// Validate implements Validator.
func (r *NotesSave) Validate() error {
	if utf8.RuneCountInString(r.Text) > MaxNoteRunes {
		return fault.New(fault.TooLarge, "Notepad content too large (max 100000 characters)")
	}
	return nil
}

// Note is the result of notes.get (request payload Empty) and notes.save.
type Note struct {
	Text     string `json:"text"`
	Revision int64  `json:"revision"`
}
