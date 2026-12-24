package github

import (
	"context"
	"log/slog"
	"time"

	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// Service is GitHub sign-in. It is safe for concurrent use.
type Service struct {
	DB       *store.DB
	Ring     Ring
	Accounts Accounts
	SignIn   SignIn
	StepUp   StepUp
	Passkeys Passkeys
	Admins   AdminNames
	// LocalReserved reports names the administrator reserved for local
	// accounts elsewhere (a local directory shared with the name,
	// LOCAL_SOURCES_FILE). An account GitHub created under such a name
	// may not become that local account by unlinking GitHub. Nil
	// reserves none.
	LocalReserved func(name string) bool
	// Granted reports names a configuration grants rights to whatever
	// account carries them (TAILSCALE_SSH_ALLOWED_WEBSSH_USERS). GitHub
	// sign-in creates an account under such a name only while it is
	// limited to organizations: otherwise anybody who owns the GitHub
	// login would get the rights. Nil grants none.
	Granted func(name string) (by string, granted bool)
	Client  Client
	// Binding is the browser binding of the HTTP edge
	// (httpapi.BrowserBinding); flights are tied to it.
	Binding BindingFunc
	// Flights holds the redirects in progress.
	Flights *auth.Flights
	// FirstAccountHost reports whether the host of a request may create
	// the first account (httpapi.FirstAccountHost), as for the bootstrap
	// registration; nil allows every host.
	FirstAccountHost HostFunc
	// Limits rates the sign-in routes ("5 per minute" per client).
	Limits auth.FactorLimits
	// Root is APPLICATION_ROOT; the callback path of redirect_uri lies
	// below it.
	Root string
	// Production is DEPLOYMENT_PROFILE=production: provisioning needs an
	// organization allowlist there.
	Production bool
	Audit      auth.Audit
	Logger     *slog.Logger
	Now        func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Service) audit() auth.Audit { return auth.AuditOrLog(s.Audit, s.Logger) }

// Begin returns the authorization URL of the active configuration for
// the flight's state and PKCE challenge.
func (s *Service) Begin(ctx context.Context, f auth.Flight) (string, error) {
	cfg, err := s.Configuration(ctx)
	if err != nil {
		return "", err
	}
	if !cfg.Active {
		return "", fault.New(fault.NotFound, "")
	}
	if f.Provider != auth.ProviderGitHub || f.State == "" || f.Verifier == "" {
		return "", fault.New(fault.InvalidRequest, "")
	}
	return s.Client.AuthorizationURL(cfg.ClientID, cfg.RedirectURI, f.State, f.Challenge()), nil
}

// complete checks the callback against the flight (Flight.Accept), then
// exchanges the code with the verifier, reads the profile and applies the
// organization policy.
func (s *Service) complete(ctx context.Context, cfg Configuration, secret string, f auth.Flight, cb auth.Callback) (Profile, error) {
	if err := f.Accept(cb, s.now()); err != nil {
		return Profile{}, errState
	}
	token, err := s.Client.Exchange(ctx, cfg.ClientID, secret, cfg.RedirectURI, cb.Code, f.Verifier)
	if err != nil {
		return Profile{}, err
	}
	p, err := s.Client.FetchProfile(ctx, token)
	if err != nil {
		return Profile{}, err
	}
	if err := s.Client.EnforceOrganizations(ctx, token, cfg.AllowedOrgs); err != nil {
		return Profile{}, err
	}
	return p, nil
}
