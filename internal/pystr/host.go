package pystr

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/bifrost0x/webssh/internal/idna2003"
)

// Refusals of CanonicalHost.
var (
	ErrHostRequired = errors.New("pystr: host is required")
	ErrHostFormat   = errors.New("pystr: invalid host format")
)

// CanonicalHost is canonicalize_hostname of app/network_policy.py: the
// value stripped, one pair of brackets and all trailing dots removed, an
// IP literal in Python's string form, a name converted with the IDNA 2003
// codec and lower-cased, with RFC 1123 labels. addr is the parsed address
// when the value is an IP literal and the zero Addr for a name.
//
// An IPv6 scope is accepted as ipaddress.ip_address accepts it: any
// non-empty text without "%" or "/", except that it must not end in white
// space. Callers that dial the address or use it as host-key identity
// restrict the scope further with ScopeAllowed; stored profiles keep the
// Python form.
func CanonicalHost(raw string) (canonical string, addr netip.Addr, err error) {
	value := Strip(raw)
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") && len(value) >= 2 {
		value = value[1 : len(value)-1]
	}
	value = strings.TrimRight(value, ".")
	if value == "" {
		return "", netip.Addr{}, ErrHostRequired
	}
	if addr, ok := IPAddress(value); ok {
		// The dots or brackets removed above can leave white space at the
		// end of the scope, and canonicalizing the result would strip it.
		if zone := addr.Zone(); RStrip(zone) != zone {
			return "", netip.Addr{}, ErrHostFormat
		}
		return addr.String(), addr, nil
	}
	encoded, err := idna2003.Encode(value)
	if err != nil {
		return "", netip.Addr{}, ErrHostFormat
	}
	canonical = strings.ToLower(encoded)
	if len(canonical) > 253 {
		return "", netip.Addr{}, ErrHostFormat
	}
	for label := range strings.SplitSeq(canonical, ".") {
		if !validLabel(label) {
			return "", netip.Addr{}, ErrHostFormat
		}
	}
	return canonical, netip.Addr{}, nil
}

// IPAddress is ipaddress.ip_address for a str: dotted IPv4 without
// leading zeros, IPv6 with an optional scope that holds neither "%" nor
// "/". netip.Addr.String is Python's string form (RFC 5952 compression,
// IPv4-mapped addresses with a dotted tail, the scope after "%").
func IPAddress(s string) (netip.Addr, bool) {
	if strings.Contains(s, "/") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || strings.Contains(addr.Zone(), "%") {
		return netip.Addr{}, false
	}
	return addr, true
}

// ScopeAllowed reports whether the scope of addr, if any, is one WebSSH
// connects to: an interface name or index of at most 15 letters, digits,
// '_', '-' and '.' on a link-local unicast, link-local multicast or
// interface-local multicast IPv6 address. This deliberately narrows
// Python's rule. Python accepted any scope, but glibc refused every
// non-numeric one when connecting; Go ignores the scope when dialing other
// addresses, and the scope is part of the host-key identity and of the
// known_hosts line, so known_hosts pattern characters or white space in it
// would change what the line matches.
func ScopeAllowed(addr netip.Addr) bool {
	zone := addr.Zone()
	if zone == "" {
		return true
	}
	if addr.Is4In6() || !(addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast()) {
		return false
	}
	if len(zone) > 15 {
		return false
	}
	for i := range len(zone) {
		c := zone[i]
		if c != '_' && c != '-' && c != '.' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}
