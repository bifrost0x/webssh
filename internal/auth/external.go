package auth

import (
	"context"
	"time"
)

// ProviderName names an external identity provider. The values of LDAP
// and GitHub are also the accounts.Manager values of the accounts they
// provision; OIDC never manages an account (models.py: only LDAP and
// GitHub identities make an account managed).
type ProviderName string

// External providers.
const (
	ProviderLDAP   ProviderName = "ldap"
	ProviderOIDC   ProviderName = "oidc"
	ProviderGitHub ProviderName = "github"
)

// Paths of the external sign-in routes, relative to the application
// root. The callback paths are registered at the identity providers and
// stored in the GitHub configuration (redirect_uri), so they never change;
// the route catalog of internal/httpapi is tested
// against them.
const (
	PathLDAPLogin      = "/login/ldap"
	PathOIDCLogin      = "/oidc/login"
	PathOIDCCallback   = "/oidc/callback"
	PathGitHubLogin    = "/auth/github/login"
	PathGitHubCallback = "/auth/github/callback"
)

// Purpose says why a redirect provider is asked; the values are those of
// the Python login state (oidc_routes.py, github_auth_routes.py).
type Purpose string

// Purposes of a redirect.
const (
	// PurposeSignIn signs in; the callback starts the pending sign-in of
	// internal/auth, so second factors still apply.
	PurposeSignIn Purpose = "login"
	// PurposeLink binds the identity to the signed-in account (own account
	// only). The provider is asked to authenticate again.
	PurposeLink Purpose = "link"
	// PurposeStepUp proves the user again for one step-up intent; the
	// provider is asked to authenticate again (prompt=login, max_age=0
	// for OIDC).
	PurposeStepUp Purpose = "step_up"
)

// Identity is what an external provider vouches for. Subject is the
// stable key of the identity table: the OIDC sub, the numeric GitHub user
// id, the canonical LDAP unique attribute. Login names can change and are
// never used to find an account.
type Identity struct {
	Provider ProviderName
	// Issuer is the OIDC issuer, the LDAP provider id (LDAP_PROVIDER_ID)
	// or "" for GitHub.
	Issuer  string
	Subject string
	// Username is the name the provider shows (directory username, GitHub
	// login, preferred_username); it proposes the name of an account that
	// is provisioned and is shown in the administration.
	Username      string
	DisplayName   string
	Email         string
	EmailVerified bool
	// DistinguishedName is the entry of an LDAP identity.
	DistinguishedName string
	// Assurance is what the provider's authentication is worth here: BASIC,
	// or more for OIDC when acr or amr meet OIDC_MFA_* or
	// OIDC_PHISHING_RESISTANT_*. Methods are the amr values.
	Assurance Assurance
	Methods   []string
}

// LinkedIdentity is one row of a provider's identity table as the
// administration and the account page show it.
type LinkedIdentity struct {
	ID       int64
	UserID   int64
	Provider ProviderName
	Issuer   string
	Subject  string
	Username string
	// Provisioned is set when the provider created the account
	// (provisioned_by_github; LDAP accounts it created).
	Provisioned    bool
	CreatedAt      time.Time
	LastVerifiedAt time.Time
}

// Revalidator re-checks the external standing of a signed-in account
// (LDAP: the entry still exists, matches the filter and has the same
// unique attribute; LDAP_SESSION_REVALIDATION_SECONDS). A refusal revokes
// the account's sessions through internal/session before it returns; a
// directory that cannot be reached counts as a refusal (fail closed, as
// in ldap_session.py). It runs as a background job (internal/jobs) and on
// demand before a request when the last check is older than the interval.
type Revalidator interface {
	Revalidate(ctx context.Context, userID int64) error
}
