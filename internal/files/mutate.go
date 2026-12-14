package files

import (
	"context"
	"path"
	"strings"
	"unicode"

	"github.com/bifrost0x/webssh/internal/fault"
)

var (
	errMove = fault.New(fault.InvalidRequest, "The move request is invalid.")
	// errBackslashName refuses a new name with a backslash; the page shows
	// its own text for the reason.
	errBackslashName = &fault.Error{Code: fault.InvalidRequest, Message: "Names cannot contain a backslash.",
		Details: map[string]any{"reason": "name_backslash"}}
	errDestination = fault.New(fault.FileConflict, "A file or folder already exists at the destination.")
)

// Mkdir creates one directory (create_directory).
func (s *Service) Mkdir(ctx context.Context, c Caller, sourceID, dir string) (string, error) {
	p, err := s.cleanTarget(dir)
	if err != nil {
		return "", err
	}
	r, err := s.resolve(ctx, c, sourceID, CapMkdir)
	if err != nil {
		return "", err
	}
	defer r.release()
	err = r.b.Mkdir(ctx, p)
	s.audit(c, r, "mkdir", err, p, 0)
	return dir, err
}

// CreateFile creates an empty file name in parent and never replaces an
// existing one (create_file).
func (s *Service) CreateFile(ctx context.Context, c Caller, sourceID, parent, name string) (string, error) {
	dir, err := s.clean(parent)
	if err != nil {
		return "", err
	}
	p, err := Join(dir, name)
	if err == nil {
		p, err = s.cleanTarget(p)
	}
	if err != nil {
		return "", err
	}
	r, err := s.resolve(ctx, c, sourceID, CapCreateFile)
	if err != nil {
		return "", err
	}
	defer r.release()
	_, err = r.b.Write(ctx, p, strings.NewReader(""), WriteOptions{Exclusive: true, Size: 0, MaxBytes: 1, Private: true})
	result := "COMPLETED"
	if err != nil {
		result = strings.ToUpper(string(fault.CodeOf(err)))
	}
	s.auditResult(c, r, "create_file", result, p, 0)
	return p, err
}

// Rename moves an item within its source (rename_file). It never replaces:
// an existing destination is a conflict. Moving an item onto itself or
// into its own subtree is refused; on a case-insensitive source the names
// compare case-folded.
func (s *Service) Rename(ctx context.Context, c Caller, sourceID, oldPath, newPath string) error {
	from, err1 := s.cleanExisting(oldPath)
	to, err2 := s.cleanExisting(newPath)
	if err1 != nil || err2 != nil {
		return errMove
	}
	// A move keeps its name; only a changed name must be a valid new one.
	if leaf := path.Base(to); leaf != path.Base(from) {
		switch {
		case strings.ContainsRune(leaf, '\\'):
			return errBackslashName
		case strings.TrimFunc(leaf, unicode.IsSpace) == "":
			return errMove
		}
	}
	r, err := s.resolve(ctx, c, sourceID, CapRename)
	if err != nil {
		return err
	}
	defer r.release()
	fold := r.caps.CaseInsensitive
	// On a case-insensitive source a new spelling of the same name in its
	// folder is a rename, not a move onto itself.
	caseOnly := fold && from != to && path.Dir(from) == path.Dir(to) && strings.EqualFold(from, to)
	if !caseOnly && (same(from, to, fold) || Within(from, to, fold)) {
		return errMove
	}
	err = s.rename(ctx, r, from, to, caseOnly)
	dest := r.desc.Endpoint
	if r.desc.Kind == KindLocal {
		_, dest, _ = r.desc.AuditTarget()
	}
	s.audit(c, r, "rename", err, from, 0, "destination_target_host", dest, "destination_filename", baseName(to))
	return err
}

// rename refuses an existing destination; with caseOnly the destination
// is the source itself under another spelling.
func (s *Service) rename(ctx context.Context, r resolved, from, to string, caseOnly bool) error {
	if !caseOnly {
		switch _, err := r.b.Stat(ctx, to, false); {
		case err == nil:
			return errDestination
		case !fault.Is(err, fault.FileNotFound):
			return err
		}
	}
	err := r.b.Rename(ctx, from, to)
	if fault.Is(err, fault.FileConflict) {
		return errDestination
	}
	return err
}

func same(a, b string, fold bool) bool {
	if fold {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// Delete removes a file, a link or a directory with its content, within
// the default budget (delete_item). The root of a source is never
// deleted.
func (s *Service) Delete(ctx context.Context, c Caller, sourceID, target string) error {
	p, err := s.cleanExisting(target)
	if err != nil {
		return err
	}
	r, err := s.resolve(ctx, c, sourceID, CapDelete|CapRecursive)
	if err != nil {
		return err
	}
	defer r.release()
	err = r.b.Remove(ctx, p, true, Budget{MaxMembers: s.opts.MaxMembers}.WithDefaults())
	s.audit(c, r, "delete", err, p, 0)
	return err
}

// CloseSource ends a Quick SFTP or SMB source of the caller
// (file_source_disconnect).
func (s *Service) CloseSource(c Caller, sourceID string) error {
	if _, _, err := ParseSourceID(sourceID); err != nil {
		return err
	}
	return s.reg.Close(c.P, sourceID)
}
