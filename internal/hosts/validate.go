package hosts

import (
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pystr"
	"github.com/bifrost0x/webssh/internal/quota"
)

// Host names are validated as in app/profile_manager.py: an IP address as
// ipaddress.ip_address accepts it, or an ASCII host name of RFC 1123
// labels. Names with other characters were never accepted by the profile,
// jump-host and SOCKS forms, nor by the connect path; a stored one
// (imported or hand-edited) is kept and compared in its IDNA 2003 form,
// as canonicalize_hostname does.

func validHost(raw string) bool {
	host := pystr.Strip(raw)
	if host == "" {
		return false
	}
	if _, ok := pystr.IPAddress(host); ok {
		return true
	}
	return validHostname(host)
}

// validInputHost is validHost for a host that is saved or imported now:
// an IP address may carry a zone only as netpolicy accepts it (an
// interface name or number on a link-local or interface-local address),
// because netpolicy refuses any other zone when connecting and the zone
// is part of the host-key identity.
func validInputHost(raw string) bool {
	host := pystr.Strip(raw)
	if addr, ok := pystr.IPAddress(host); ok {
		return pystr.ScopeAllowed(addr)
	}
	return validHost(host)
}

// validHostname is _HOSTNAME_PATTERN: dot-separated ASCII labels of 1 to 63
// letters, digits and hyphens, no hyphen at either end of a label.
func validHostname(s string) bool {
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !isASCIIAlnum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// validUsername is USERNAME_PATTERN: 1 to 32 of [A-Za-z0-9_.-].
func validUsername(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isASCIIAlnum(c) && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// canonicalHost is canonicalize_hostname of app/network_policy.py with
// the scope rule of Python, so a profile saved by the Python release with
// any IPv6 scope stays valid. ok is false where Python raises.
func canonicalHost(raw string) (string, bool) {
	canonical, _, err := pystr.CanonicalHost(raw)
	return canonical, err == nil
}

// UTF-8 budgets of app/connection_storage_policy.py.
const (
	profileNameMaxBytes      = 512
	profileHostMaxBytes      = 1024
	profileUsernameMaxBytes  = 128
	profileGroupMaxBytes     = 256
	profileReferenceMaxBytes = 128
	profileStartupMaxBytes   = 64 << 10
	jumpHostNameMaxBytes     = 512
	socksNameMaxBytes        = 512
	socksUsernameMaxBytes    = 255
)

const quotaPrefix = "Connection storage quota exceeded: "

func quotaError(message string) error {
	return fault.New(fault.QuotaExceeded, quotaPrefix+message)
}

// fieldBudget is one bounded_text check: the field of the record must be
// text within max UTF-8 bytes, or not larger than the stored value it
// replaces.
type fieldBudget struct {
	field string
	max   int
	label string
}

// checkBudgets is validate_profile, validate_jump_host and
// validate_socks_proxy: absent and null members are skipped where Python
// skips None (skipNull), every other value must be text.
func checkBudgets(r, legacy *record, budgets []fieldBudget, skipNull bool) error {
	for _, b := range budgets {
		v, ok := r.get(b.field)
		if skipNull && (!ok || isNull(v)) {
			continue
		}
		s, isText := asString(v)
		if !isText {
			return quotaError(b.label + " must be text")
		}
		stored := int64(-1)
		if legacy != nil {
			if old, ok := legacy.str(b.field); ok {
				stored = int64(len(old))
			}
		}
		if !quota.WithinStorage(int64(len(s)), stored, int64(b.max)) {
			return quotaError(b.label + " is too large")
		}
	}
	return nil
}

var profileBudgets = []fieldBudget{
	{"id", profileReferenceMaxBytes, "profile id"},
	{"name", profileNameMaxBytes, "profile name"},
	{"host", profileHostMaxBytes, "profile host"},
	{"username", profileUsernameMaxBytes, "profile username"},
	{"group", profileGroupMaxBytes, "profile group"},
	{"key_id", profileReferenceMaxBytes, "key reference"},
	{"jump_host_id", profileReferenceMaxBytes, "jump-host reference"},
	{"socks_proxy_id", profileReferenceMaxBytes, "SOCKS-proxy reference"},
	{"command_id", profileReferenceMaxBytes, "command reference"},
	{"command_set_id", profileReferenceMaxBytes, "command-set reference"},
	{"startup_commands", profileStartupMaxBytes, "startup commands"},
	{"parameters_override", profileStartupMaxBytes, "command parameters"},
}

var jumpBudgets = []fieldBudget{
	{"id", profileReferenceMaxBytes, "jump-host id"},
	{"name", jumpHostNameMaxBytes, "jump-host name"},
	{"host", profileHostMaxBytes, "jump-host host"},
	{"username", profileUsernameMaxBytes, "jump-host username"},
	{"key_id", profileReferenceMaxBytes, "key reference"},
}

var socksBudgets = []fieldBudget{
	{"id", profileReferenceMaxBytes, "SOCKS-proxy id"},
	{"name", socksNameMaxBytes, "SOCKS-proxy name"},
	{"host", profileHostMaxBytes, "SOCKS-proxy host"},
	{"username", socksUsernameMaxBytes, "SOCKS-proxy username"},
}
