// Package keysetup moves a saved host from password to key sign-in: it
// connects with the password, adds the public key to the account on the
// host, signs in once more with nothing but the key, and only then changes
// the saved host. A run that fails on the way takes back what it did.
package keysetup

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// Host is a saved host as the change needs it.
type Host struct {
	Name     string
	Password bool // it signs in with a password
	// Endpoint identifies address, port, user and route.
	Endpoint string
}

// Hosts reads and changes the saved hosts (internal/hosts).
type Hosts interface {
	Host(ctx context.Context, owner int64, id string) (Host, error)
	// UseKey changes a host that still is h to sign in with the key and
	// releases its saved password. It returns the id of that password when
	// nothing else uses it.
	UseKey(ctx context.Context, owner int64, id string, h Host, keyID string) (unused string, err error)
}

// Key is a stored SSH key.
type Key struct {
	ID, Name string
	// AuthorizedKey is the public key as "<type> <base64>".
	AuthorizedKey string
}

// Keys is the key store of the caller (internal/vault).
type Keys interface {
	// Create stores a new key named after name; it spends the step-up grant.
	// legacy asks for a key type old servers know.
	Create(ctx context.Context, name string, legacy bool, grant string) (Key, error)
	Get(ctx context.Context, id string) (Key, error)
	// Discard deletes a key this run created.
	Discard(ctx context.Context, id string) error
}

// Connector resolves the saved host and asks the user like terminal.open
// (internal/terminal).
type Connector interface {
	Target(ctx context.Context, owner int64, req protocol.OpenTarget) (client.Target, error)
	NeedsVariant(t client.Target) bool
	Interact(ctx context.Context, peer protocol.Peer, requestID string, t client.Target) (client.Interaction, context.Context, func(), error)
}

// Dialer is the shared SSH dialer.
type Dialer interface {
	Dial(ctx context.Context, t client.Target, ix client.Interaction) (*client.Conn, error)
}

// Auditor records the change.
type Auditor interface {
	Security(event string, kv ...any)
	SecurityWarning(event string, kv ...any)
}

// Service serves hosts.key_setup.*. Every field but Log is required.
type Service struct {
	Hosts     Hosts
	Keys      Keys
	Connector Connector
	Dialer    Dialer
	Audit     Auditor
	Log       *slog.Logger

	mu      sync.Mutex
	running map[int64]*run // one per account
}

type run struct {
	peer      uint64
	requestID string
	cancel    context.CancelFunc
}

const (
	rateConnect = "ssh_connect" // shared with the terminal
	maxPayload  = 32 << 10
	runTimeout  = 5 * time.Minute
	undoTimeout = 15 * time.Second
)

// Steps of a run.
const (
	stepConnect = "connect"
	stepKey     = "key"
	stepInstall = "install"
	stepVerify  = "verify"
	stepSave    = "save"
)

var (
	errVariant = fault.Refused(fault.NotAvailable, "key_setup_unsupported",
		"Hosts behind an SSH gateway and Tailscale SSH hosts manage their sign-in themselves.")
	errNotPassword = fault.Refused(fault.Conflict, "key_setup_done", "This host already signs in with a key.")
	errRejected    = fault.Refused(fault.Conflict, "key_setup_rejected",
		"The host does not let you in with the key alone. Check that its SSH server allows key sign-in (PubkeyAuthentication) and reads ~/.ssh/authorized_keys.")
	errOpenHome = fault.Refused(fault.Conflict, "key_setup_home",
		"The host ignores the key because other users may write to the home directory. Run chmod go-w ~ on the host and try again.")
	errRunning = fault.Refused(fault.Busy, "key_setup_running", "Another host is being changed right now. Wait until it is done.")
)

// Routes are the realtime types of the area.
func (s *Service) Routes() []protocol.Route {
	return []protocol.Route{
		protocol.Handle(protocol.TypeKeySetupRun, protocol.Spec{Async: true, Mutates: true, RateKey: rateConnect,
			MaxPayload: maxPayload, Timeout: runTimeout}, s.run),
		protocol.Handle(protocol.TypeKeySetupCancel, protocol.Spec{}, s.cancel),
	}
}

func (s *Service) run(ctx context.Context, peer protocol.Peer, req protocol.KeySetupRun) (protocol.KeySetupDone, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.KeySetupDone{}, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !s.begin(p.UserID, &run{peer: peer.ID(), requestID: req.RequestID, cancel: cancel}) {
		return protocol.KeySetupDone{}, errRunning
	}
	defer s.end(p.UserID)
	c := &change{Service: s, p: p, peer: peer, req: req}
	out, err := c.do(ctx)
	if err != nil {
		c.undo(ctx)
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fault.New(fault.Cancelled, "")
		}
		err = c.withLeftover(err)
	}
	c.audit(out, err)
	return out, err
}

func (s *Service) cancel(ctx context.Context, peer protocol.Peer, req protocol.KeySetupCancel) (*protocol.Empty, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.running[p.UserID]
	if r == nil || r.peer != peer.ID() || r.requestID != req.RequestID {
		return nil, fault.New(fault.NotFound, "")
	}
	r.cancel()
	return &protocol.Empty{}, nil
}

func (s *Service) begin(userID int64, r *run) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[userID] != nil {
		return false
	}
	if s.running == nil {
		s.running = map[int64]*run{}
	}
	s.running[userID] = r
	return true
}

func (s *Service) end(userID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, userID)
}
