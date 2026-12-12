package local

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// Accounts looks up the account of a session (provided by
// internal/accounts).
type Accounts interface {
	Get(ctx context.Context, id int64) (accounts.Account, error)
}

// Auditor writes security events (provided by internal/audit).
type Auditor interface {
	Security(event string, kv ...any)
}

// Sources is the registry of open file sources (provided by
// internal/files).
type Sources interface {
	RegisterKind(kind files.SourceKind, open files.Opener)
	Resolve(ctx context.Context, p principal.Principal, sourceID string, need files.Capability) (files.Backend, func(), error)
	Describe(p principal.Principal, sourceID string) (files.Descriptor, files.Capabilities, error)
}

// Service shares the configured local sources with the accounts their
// grants name. Every check runs on the server when a source is opened;
// a source the account may not use answers exactly like an unknown one.
type Service struct {
	sources  []*Source
	byID     map[string]*Source
	Accounts Accounts
	Registry Sources
	Audit    Auditor
	Logger   *slog.Logger
	// Chmod reads the admin switch sftp_chmod_enabled when a source is
	// opened, as for SFTP; off, the source offers no permission changes.
	// Nil leaves them on. ChmodSwitch, when set, reads it on every use
	// instead, so a change applies to open sources as well.
	Chmod       func(context.Context) bool
	ChmodSwitch func() bool

	// scans runs the discovery scans of the sources until Close.
	scans *scanGroup
}

// Close ends the discovery scans that still run and waits for them; no
// scan starts after it.
func (s *Service) Close() {
	s.scans.close()
}

// NewService prepares the definitions; nothing is opened.
func NewService(defs []Definition, p Protected) *Service {
	s := &Service{byID: map[string]*Source{}, scans: newScanGroup()}
	g := newGuard(p) // one scan of the protected directories for all sources
	for _, d := range defs {
		src := NewSource(d, p)
		src.guard = g
		src.scans = s.scans
		s.sources = append(s.sources, src)
		s.byID[d.ID] = src
	}
	return s
}

// Register makes the registry open local sources on first use.
// It also hands the logger to the sources, which log the outcome of
// their discovery scan.
func (s *Service) Register() {
	for _, src := range s.sources {
		src.logger = s.Logger
	}
	s.Registry.RegisterKind(files.SourceLocal, s.open)
}

func (s *Service) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Service) audit(event string, kv ...any) {
	if s.Audit != nil {
		s.Audit.Security(event, kv...)
	}
}

// account returns the account of p as the store has it now; a recovery
// session or an account that is gone or locked is never granted.
func (s *Service) account(ctx context.Context, p principal.Principal) (Account, bool) {
	if p.UserID == 0 || p.Recovery || s.Accounts == nil {
		return Account{}, false
	}
	acc, err := s.Accounts.Get(ctx, p.UserID)
	if err != nil || acc.IsLocked {
		return Account{}, false
	}
	return Account{Name: acc.Username, Managed: acc.Managed, Admin: acc.IsAdmin}, true
}

// open is the files.Opener of the kind "local".
func (s *Service) open(ctx context.Context, p principal.Principal, handle string) (files.Descriptor, files.Backend, error) {
	src, ok := s.byID[handle]
	acc, known := s.account(ctx, p)
	if !ok || !known || !src.Def.Grants.Allows(acc) {
		if ok {
			s.audit("LOCAL_SOURCE_REFUSED", "user", p.Username, "source", handle, "reason", "not_shared", "ip", p.AuditIP())
		}
		return files.Descriptor{}, nil, errUnavailable
	}
	b, err := src.Open(ctx)
	switch {
	case err != nil:
	case s.ChmodSwitch != nil:
		b.chmodSwitch = s.ChmodSwitch
	case s.Chmod != nil && !s.Chmod(ctx):
		b.withoutChmod()
	}
	if err != nil {
		st := src.Status().State
		s.audit("LOCAL_SOURCE_REFUSED", "user", p.Username, "source", handle, "reason", string(st), "ip", p.AuditIP())
		s.logger().WarnContext(ctx, "local source unavailable", "source", handle, "state", string(st), "error", err)
		return files.Descriptor{}, nil, err
	}
	s.audit("LOCAL_SOURCE_OPENED", "user", p.Username, "source", handle, "mode", modeName(src.Def.ReadOnly), "ip", p.AuditIP())
	return src.Descriptor(), b, nil
}

func modeName(readOnly bool) string {
	if readOnly {
		return "read-only"
	}
	return "read-write"
}

// Listed is a source as the file workspace offers it.
type Listed struct {
	SourceID string
	Name     string
	ReadOnly bool
}

// Available returns the sources p may open, in configuration order.
func (s *Service) Available(ctx context.Context, p principal.Principal) []Listed {
	acc, ok := s.account(ctx, p)
	if !ok {
		return nil
	}
	var out []Listed
	for _, src := range s.sources {
		if src.Def.Grants.Allows(acc) {
			out = append(out, Listed{SourceID: "local:" + src.Def.ID, Name: src.Def.Name, ReadOnly: src.Def.ReadOnly})
		}
	}
	return out
}

// SharedWithEveryAccount returns the ids of the sources shared with the
// role "user", which every account holds, including accounts created by
// self-registration or provisioned by an LDAP, GitHub or OIDC sign-in.
func (s *Service) SharedWithEveryAccount() []string {
	var ids []string
	for _, src := range s.sources {
		if slices.Contains(src.Def.Grants.roles, RoleUser) {
			ids = append(ids, src.Def.ID)
		}
	}
	return ids
}

// statusBudget bounds the probes of the administration page, well below
// the two-minute write deadline of the HTTP edge.
var statusBudget = 20 * time.Second

// Statuses probes every source for the administration page. The probes
// run side by side within statusBudget; a probe that has not finished by
// then (a hanging network mount) shows the source as not responding.
func (s *Service) Statuses(ctx context.Context) []Status {
	ctx, cancel := context.WithTimeout(ctx, statusBudget)
	defer cancel()
	out := make([]Status, len(s.sources))
	var wg sync.WaitGroup
	for i, src := range s.sources {
		wg.Go(func() { out[i] = src.Probe(ctx) })
	}
	wg.Wait()
	return out
}

// Routes are the files.local.* message types.
func (s *Service) Routes() []protocol.Route {
	open := protocol.Spec{Async: true, Timeout: maxOperationTimeout + 10*time.Second}
	return []protocol.Route{
		protocol.Handle(protocol.TypeFilesLocalList, protocol.Spec{}, s.listRoute),
		protocol.Handle(protocol.TypeFilesLocalOpen, open, s.openRoute),
	}
}

func (s *Service) listRoute(ctx context.Context, _ protocol.Peer, _ protocol.Empty) (protocol.FilesLocalSources, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.FilesLocalSources{}, err
	}
	out := protocol.FilesLocalSources{LocalSources: []protocol.FilesLocalSource{}}
	for _, l := range s.Available(ctx, p) {
		out.LocalSources = append(out.LocalSources, protocol.FilesLocalSource{SourceID: l.SourceID, Name: l.Name, ReadOnly: l.ReadOnly})
	}
	return out, nil
}

func (s *Service) openRoute(ctx context.Context, _ protocol.Peer, req protocol.FilesLocalOpen) (protocol.FilesLocalOpened, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.FilesLocalOpened{}, err
	}
	kind, _, err := files.ParseSourceID(req.SourceID)
	if err != nil || kind != files.SourceLocal {
		return protocol.FilesLocalOpened{}, errUnavailable
	}
	_, release, err := s.Registry.Resolve(ctx, p, req.SourceID, files.CapList)
	if err != nil {
		if _, ok := fault.From(err); !ok {
			err = errUnavailable
		}
		return protocol.FilesLocalOpened{}, err
	}
	release()
	d, caps, err := s.Registry.Describe(p, req.SourceID)
	if err != nil {
		return protocol.FilesLocalOpened{}, err
	}
	return protocol.FilesLocalOpened{RequestID: req.RequestID, FileSource: files.PublicSource(d, caps)}, nil
}
