package hostops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/store"
)

// Notes keeps the notes of every user. This release serves the
// note without a host, the notepad of the workspace.
type Notes struct {
	DB *store.DB

	now func() time.Time // time.Now when nil
}

var errNoteTooLarge = fault.New(fault.TooLarge, "Notepad content too large (max 100000 characters)")

// Note returns the note of owner without a host and its revision: "" and
// 0 when there is none.
func (n *Notes) Note(ctx context.Context, owner int64) (string, int64, error) {
	var body string
	var revision int64
	err := n.DB.Read(ctx, func(tx *store.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT body, revision FROM hostops_notes WHERE user_id = ? AND profile_id IS NULL`, owner).Scan(&body, &revision)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return "", 0, fault.Wrap(fault.StorageError, err, "Failed to load notepad")
	}
	return body, revision, nil
}

var errNoteConflict = fault.New(fault.EditConflict, "The notes changed in another window.")

// SaveNote replaces the note of owner without a host and returns the
// stored text and its new revision. It returns only after the note is
// stored; an empty note removes it (revision 0) and a new one starts at
// newNoteRevision. With expected set, the
// note is replaced only if its revision still equals *expected; pages
// loaded before revisions were sent save without one and keep replacing
// the note unconditionally.
func (n *Notes) SaveNote(ctx context.Context, owner int64, text string, expected *int64) (string, int64, error) {
	if utf8.RuneCountInString(text) > protocol.MaxNoteRunes {
		return "", 0, errNoteTooLarge
	}
	var revision int64
	err := n.DB.Write(ctx, func(tx *store.Tx) error {
		var current int64
		err := tx.QueryRowContext(ctx, `SELECT revision FROM hostops_notes WHERE user_id = ? AND profile_id IS NULL`, owner).Scan(&current)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if expected != nil && *expected != current {
			return errNoteConflict
		}
		switch {
		case text == "":
			revision = 0
			_, err = tx.ExecContext(ctx, `DELETE FROM hostops_notes WHERE user_id = ? AND profile_id IS NULL`, owner)
		case exists:
			revision = current + 1
			_, err = tx.ExecContext(ctx, `UPDATE hostops_notes SET body = ?, revision = ? WHERE user_id = ? AND profile_id IS NULL`, text, revision, owner)
		default:
			revision = n.newNoteRevision()
			_, err = tx.ExecContext(ctx, `INSERT INTO hostops_notes (user_id, profile_id, body, revision) VALUES (?, NULL, ?, ?)`, owner, text, revision)
		}
		return err
	})
	if errors.Is(err, errNoteConflict) {
		return "", 0, err
	}
	if err != nil {
		return "", 0, fault.Wrap(fault.StorageError, err, "Failed to save notepad")
	}
	return text, revision, nil
}

// newNoteRevision is the first revision of a note stored after there was
// none. An empty note has no row (the schema refuses an empty body), so the
// revisions of a note cleared earlier are not remembered. Starting at the
// current time in microseconds keeps a page that still holds one of them
// from matching the new note: that would take more saves than microseconds
// passed since the earlier note was created. The value stays below 2^53,
// so the page reads it exactly, until the year 2255.
func (n *Notes) newNoteRevision() int64 {
	now := time.Now
	if n.now != nil {
		now = n.now
	}
	return max(now().UnixMicro(), 1)
}

// ImportNote stores one legacy note in the migration's transaction: the
// notepad of settings.json with profileID "" (an empty notepad is not
// stored), or the notes of a host context with its revision.
func ImportNote(ctx context.Context, tx *store.Tx, owner int64, profileID, body string, revision int64) error {
	if body == "" {
		return nil
	}
	if revision < 0 {
		return fmt.Errorf("hostops: note revision %d is negative", revision)
	}
	var profile any
	if profileID != "" {
		profile = profileID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO hostops_notes (user_id, profile_id, body, revision) VALUES (?, ?, ?, ?)`,
		owner, profile, body, revision); err != nil {
		return fmt.Errorf("hostops: import note: %w", err)
	}
	return nil
}
