package netpolicy

import (
	"errors"
	"net/netip"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pystr"
)

// Host name refusals. The texts are safe to show.
var (
	errHostRequired = fault.New(fault.InvalidValue, "Host is required.")
	errHostFormat   = fault.New(fault.InvalidValue, "Invalid host format.")
)

// CanonicalHost returns the form used for policy decisions and host-key
// identity: canonicalize_hostname of app/network_policy.py (see
// pystr.CanonicalHost), with the scope of an IPv6 literal restricted by
// pystr.ScopeAllowed. Host keys of the Python release are stored under this form.
func CanonicalHost(raw string) (string, error) {
	canonical, addr, err := pystr.CanonicalHost(raw)
	switch {
	case errors.Is(err, pystr.ErrHostRequired):
		return "", errHostRequired
	case err != nil || addr.IsValid() && !pystr.ScopeAllowed(addr):
		return "", errHostFormat
	}
	return canonical, nil
}

// parsePythonAddr accepts what ipaddress.ip_address accepts for a string:
// dotted IPv4 without leading zeros and IPv6 with an optional scope, the
// scope restricted by pystr.ScopeAllowed.
func parsePythonAddr(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || !pystr.ScopeAllowed(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}
