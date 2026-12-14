package transfer

import (
	"path"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// caseError is a copy refused because two names below the folder differ
// only in case and the destination does not tell them apart; rel is the
// second one relative to the folder.
type caseError struct{ rel string }

func (e *caseError) Error() string { return errCase.Error() + ": " + e.rel }
func (e *caseError) Unwrap() error { return errCase }

// nameError is a copy refused because the destination does not accept a
// name below the folder; rel is that name relative to the folder.
type nameError struct{ rel string }

func (e *nameError) Error() string { return errName.Error() + ": " + e.rel }
func (e *nameError) Unwrap() error { return errName }

var errName = files.WithReason(fault.New(fault.TransferUnavailable, "A name in the folder is not allowed at the destination"),
	files.ReasonNameRefused)

var (
	errCase      = fault.New(fault.FileConflict, "Names differ only in case")
	errBackslash = fault.New(fault.TransferUnavailable, "A name in the folder contains a backslash")
)

// names refuses a tree whose names the destination cannot take as they
// are, before anything is written. A backslash is an ordinary character on
// SFTP but a separator on SMB and Windows, so it stays within its source.
// A case-insensitive destination would store names that differ only in
// case under one name: one would overwrite the other (or two folders
// would merge) while the copy reports success.
func (c *copier) names(entries []files.Entry, prefix string) error {
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, prefix)
		if !c.sameSource && strings.ContainsRune(rel, '\\') {
			return errBackslash
		}
		if c.validName != nil && !c.validName(path.Base(rel)) {
			return &nameError{rel: rel}
		}
		if !c.fold {
			continue
		}
		key := strings.ToUpper(rel)
		if _, dup := seen[key]; dup {
			return &caseError{rel: rel}
		}
		seen[key] = struct{}{}
	}
	return nil
}
