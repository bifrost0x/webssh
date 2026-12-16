package sftp

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// Rate-limit buckets of the Python handlers.
const (
	RateConnect    = "ssh_connect"             // RATELIMIT_SSH_CONNECT, shared with the terminal
	RateProbe      = "session_sftp_capability" // CAPABILITY_RATE_LIMIT
	RateDirectory  = "session_directory"
	quickPayload   = 32 << 10
	maxIdentifier  = 128
	quickCloseWait = 30 * time.Second
)

// Connector is the terminal side of Quick SFTP (internal/terminal through
// cmd/webssh): it checks and resolves the typed or saved target like
// terminal.open, saved passwords included, and asks the user about host
// keys and banners with the prompts of the terminal.
type Connector interface {
	Target(ctx context.Context, owner int64, req protocol.OpenTarget) (client.Target, error)
	Interaction(peer protocol.Peer, requestID string) client.Interaction
	// NeedsVariant reports a target of the SSH gateway or Tailscale SSH;
	// PrepareFiles prepares the gateway form of one (quick_gateway.go).
	NeedsVariant(t client.Target) bool
	PrepareFiles(ctx context.Context, peer protocol.Peer, requestID string, t client.Target) (client.Target, context.Context, func(), error)
	// InteractFiles is Interaction for an ordinary target whose page also
	// answers further keyboard-interactive rounds; the attempt runs in the
	// returned context and calls the returned function once it is over.
	InteractFiles(ctx context.Context, peer protocol.Peer, requestID string, t client.Target) (client.Interaction, context.Context, func(), error)
}

// Registry is the file source registry (internal/files).
type Registry interface {
	Reserve(ctx context.Context, p principal.Principal, kind files.SourceKind) (*files.Slot, error)
	Describe(p principal.Principal, sourceID string) (files.Descriptor, files.Capabilities, error)
	Close(p principal.Principal, sourceID string) error
}

// Area serves the realtime types of the SFTP sources.
type Area struct {
	Quick     *Quick
	Registry  Registry
	Connector Connector
	Sessions  Sessions

	mu      sync.Mutex
	probing map[string]bool // sessions with a directory probe running
	quick   map[quickKey]*quickAttempt
}

// Routes are the files.quick.* and files.session.* types.
func (a *Area) Routes() []protocol.Route {
	open := protocol.Spec{Async: true, Mutates: true, RateKey: RateConnect, MaxPayload: quickPayload,
		Timeout: 5 * time.Minute}
	return []protocol.Route{
		protocol.Handle(protocol.TypeFilesQuickOpen, open, a.quickOpen),
		protocol.Handle(protocol.TypeFilesQuickCancel, protocol.Spec{}, a.quickCancel),
		protocol.Handle(protocol.TypeFilesQuickClose, protocol.Spec{Mutates: true, Timeout: quickCloseWait}, a.quickClose),
		protocol.Handle(protocol.TypeFilesSessionProbe, protocol.Spec{Async: true, RateKey: RateProbe, Timeout: 2 * ProbeTimeout}, a.probe),
		protocol.Handle(protocol.TypeFilesSessionDirectory, protocol.Spec{Async: true, RateKey: RateDirectory, Timeout: 2 * DirectoryTimeout}, a.directory),
	}
}

// quotaRefusal is the answer of the Python pool when the user has too many
// quick connections, with the limit that was reached.
func quotaRefusal(err error) error {
	refused := fault.New(fault.Busy, "Maximum number of quick connections reached")
	refused.Details = fault.DetailsOf(err)
	return refused
}

func (a *Area) quickOpen(ctx context.Context, peer protocol.Peer, req protocol.FilesQuickOpen) (protocol.FilesQuickOpened, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.FilesQuickOpened{}, err
	}
	if len(req.ClientRequestID) > maxIdentifier {
		return protocol.FilesQuickOpened{}, fault.New(fault.InvalidRequest, "")
	}
	// Persistent sessions and the gateway's temporary terminal belong to
	// the terminal; Quick SFTP is one file source. interactive says the
	// page answers prompts: those of a gateway selector and further rounds
	// of keyboard-interactive.
	interactive := req.Interactive
	req.UseTmux, req.TmuxSessionName, req.Interactive = false, "", false
	t, err := a.Connector.Target(ctx, p.UserID, req.OpenTarget)
	if err != nil {
		return protocol.FilesQuickOpened{}, err
	}
	plan, err := a.planQuick(ctx, peer, req, interactive, t)
	if err != nil {
		return protocol.FilesQuickOpened{}, err
	}
	defer plan.end()
	t, ctx = plan.target, plan.ctx
	slot, err := a.Registry.Reserve(ctx, p, files.SourceSFTPQuick)
	if err != nil {
		if fault.Is(err, fault.Busy) {
			err = quotaRefusal(err)
		}
		return protocol.FilesQuickOpened{}, err
	}
	d, b, err := a.Quick.Open(ctx, p, t, plan.ix)
	if err != nil {
		slot.Release()
		return protocol.FilesQuickOpened{}, err
	}
	if peer.Context().Err() != nil || ctx.Err() != nil || !a.commitQuick(peer, req.ClientRequestID) {
		slot.Release()
		_ = b.Close()
		return protocol.FilesQuickOpened{}, fault.New(fault.Cancelled, "")
	}
	id, err := slot.Add(d, b)
	if err != nil {
		return protocol.FilesQuickOpened{}, err
	}
	d, caps, err := a.Registry.Describe(p, id)
	if err != nil {
		return protocol.FilesQuickOpened{}, err
	}
	_, handle, _ := files.ParseSourceID(id)
	return protocol.FilesQuickOpened{
		ClientRequestID: req.ClientRequestID, ConnectionID: handle, Host: t.Hop.Host, Port: t.Hop.Port,
		Username: t.Hop.User, FileSource: files.PublicSource(d, caps),
	}, nil
}

func (a *Area) quickClose(ctx context.Context, _ protocol.Peer, req protocol.FilesQuickClose) (protocol.FilesQuickClosed, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.FilesQuickClosed{}, err
	}
	if req.ConnectionID == "" {
		return protocol.FilesQuickClosed{}, fault.New(fault.InvalidRequest, "Connection ID required")
	}
	id, err := files.FormatSourceID(files.SourceSFTPQuick, req.ConnectionID)
	if err == nil {
		err = a.Registry.Close(p, id)
	}
	if err != nil {
		return protocol.FilesQuickClosed{}, fault.New(fault.SourceUnavailable, "Unauthorized access to connection")
	}
	return protocol.FilesQuickClosed(req), nil
}

func validIdentifier(s string) bool { return s != "" && len(s) <= maxIdentifier }

func (a *Area) probe(ctx context.Context, _ protocol.Peer, req protocol.FilesSessionProbe) (protocol.FilesSessionCapability, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.FilesSessionCapability{}, err
	}
	if !validIdentifier(req.SessionID) || !validIdentifier(req.RequestID) {
		return protocol.FilesSessionCapability{}, fault.New(fault.InvalidRequest, "")
	}
	out := protocol.FilesSessionCapability{SessionID: req.SessionID, RequestID: req.RequestID}
	sess, err := a.Sessions.Session(ctx, p, req.SessionID)
	if err != nil {
		return out, fault.New(fault.SourceUnavailable, "")
	}
	switch err := Probe(ctx, sess.Conn, a.Quick.Options); {
	case err == nil:
		out.Available = true
	case fault.Is(err, fault.ChannelRejected):
		return out, err
	case errors.Is(err, context.Canceled):
		return out, err
	}
	// Any other failure means the session has no browsable SFTP.
	return out, nil
}

func (a *Area) directory(ctx context.Context, _ protocol.Peer, req protocol.FilesSessionDirectoryRequest) (protocol.FilesSessionDirectory, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.FilesSessionDirectory{}, err
	}
	reason := func(r string) (protocol.FilesSessionDirectory, error) {
		return protocol.FilesSessionDirectory{Reason: &r}, nil
	}
	if !validIdentifier(req.SessionID) {
		return reason("unavailable")
	}
	sess, err := a.Sessions.Session(ctx, p, req.SessionID)
	if err != nil || sess.Exec == nil {
		return reason("unavailable")
	}
	if !a.begin(req.SessionID) {
		return reason("busy")
	}
	defer a.end(req.SessionID)
	d, err := CollectDirectory(ctx, sess.Exec, sess.Tmux)
	switch {
	case errors.Is(err, ErrDirectoryUnsupported):
		return reason("unsupported")
	case err != nil:
		return reason("unavailable")
	}
	// Read after the probe, as the Python release did: typing during the
	// probe counts.
	out := &protocol.SessionDirectory{Path: d.Path, ShellReady: d.ShellReady, ShellID: d.ShellID, Shell: d.Shell,
		BracketedPaste: d.BracketedPaste, Tmux: sess.Tmux != "", InputIdle: sess.InputIdle != nil && sess.InputIdle()}
	if d.Prompt != nil {
		out.Prompt = &protocol.PromptMarker{Generation: int(d.Prompt.Generation), Phase: d.Prompt.Phase}
	}
	return protocol.FilesSessionDirectory{Directory: out}, nil
}

// begin serializes the probes of one session (directory_probe_lock).
func (a *Area) begin(session string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.probing == nil {
		a.probing = map[string]bool{}
	}
	if a.probing[session] {
		return false
	}
	a.probing[session] = true
	return true
}

func (a *Area) end(session string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.probing, session)
}
