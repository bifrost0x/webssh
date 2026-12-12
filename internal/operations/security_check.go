package operations

import "context"

// The security check is a read-only summary for administrators of how the
// instance is exposed. It reports states, never values: no host names, no
// networks, no paths, so a screenshot of it gives away nothing the support
// report does not already contain. It connects nowhere and asks no remote
// service (no "update available").

// Proxy trust states of SecurityCheck.ProxyTrust.
const (
	ProxyTrustOff        = "off"
	ProxyTrustRestricted = "restricted"
	ProxyTrustAnyPeer    = "any_peer"
)

// SecurityCheck is the answer of GET /admin/api/security-check.
type SecurityCheck struct {
	Version string `json:"version"`
	// Profile is homelab, production or unknown.
	Profile string `json:"profile"`
	// BrowserHTTPS is whether this request reached WebSSH over HTTPS as
	// the browser saw it, including behind a proxy that is not trusted.
	BrowserHTTPS bool `json:"browser_https"`
	SecureCookie bool `json:"secure_cookie"`
	// HostRestriction is whether ALLOWED_HOSTS limits the served names.
	HostRestriction bool `json:"host_restriction"`
	// ProxyTrust is off, restricted (to TRUSTED_PROXY_CIDRS) or any_peer.
	ProxyTrust         string `json:"proxy_trust"`
	RegistrationOpen   bool   `json:"registration_open"`
	InternalSSHBlocked bool   `json:"internal_ssh_blocked"`
	// Administrators counts the unlocked administrator accounts, and
	// AdministratorsWithoutSecondFactor those that sign in without one.
	Administrators                    int `json:"administrators"`
	AdministratorsWithoutSecondFactor int `json:"administrators_without_second_factor"`
}

// SecurityFacts read the local facts of the check (provided by the
// composition root). BrowserHTTPS is filled in by the handler.
type SecurityFacts interface {
	SecurityCheck(ctx context.Context) (SecurityCheck, error)
}
