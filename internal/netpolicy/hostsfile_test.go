package netpolicy

import (
	"net/netip"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
)

// The resolver of the standard library answers a name from /etc/hosts
// with the IPv4-mapped form of an IPv4 address (::ffff:10.0.2.15), a DNS
// A record with the plain form. Both reach the same IPv4 address, so the
// policy decides on that address: a name in /etc/hosts is admitted
// exactly when its address is.
func TestHostsFileAnswersAreDecidedAsIPv4(t *testing.T) {
	p, rec, _ := newTestPolicy(t, Config{BlockInternal: true, AllowedInternal: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")}})
	p.cfg.Resolver = mapResolver{
		"lab-target": {"::ffff:10.0.2.15"},
		"blocked":    {"::ffff:10.9.0.1"},
		"loopback":   {"::ffff:127.0.0.1"},
		"public":     {"::ffff:8.8.8.8"},
	}
	for _, role := range roles {
		adm, err := p.Admit(t.Context(), role, "lab-target", 22)
		if err != nil || adm.Addr != netip.MustParseAddrPort("10.0.2.15:22") || !adm.ViaAllowance {
			t.Errorf("%s lab-target: %+v, %v", role, adm, err)
		}
		for _, host := range []string{"blocked", "loopback"} {
			if _, err := p.Admit(t.Context(), role, host, 22); !fault.Is(err, fault.TargetBlocked) {
				t.Errorf("%s %s: %v", role, host, err)
			}
		}
		if adm, err := p.Admit(t.Context(), role, "public", 22); err != nil || adm.Addr.Addr() != netip.MustParseAddr("8.8.8.8") {
			t.Errorf("%s public: %+v, %v", role, adm, err)
		}
	}
	if dest, err := p.JumpDestination(t.Context(), "lab-target", 22, false); err != nil || dest != "10.0.2.15" {
		t.Errorf("jump destination %q, %v", dest, err)
	}
	if _, err := p.DialContext(t.Context(), RoleSSH, "tcp", "lab-target:22"); err == nil || len(rec.addrs) != 1 || rec.addrs[0] != "10.0.2.15:22" {
		t.Errorf("dialed %v", rec.addrs)
	}
	// A mapped address typed by the user stays refused, as before.
	if _, err := p.Admit(t.Context(), RoleSSH, "::ffff:10.0.2.15", 22); !fault.Is(err, fault.TargetBlocked) {
		t.Errorf("mapped literal: %v", err)
	}
}

func TestLookupUnmapsIPv4(t *testing.T) {
	got, err := Lookup(t.Context(), mapResolver{"h": {"::ffff:192.0.2.1", "2001:db8::1", "192.0.2.2"}}, "h")
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.2")}
	if err != nil || len(got) != len(want) {
		t.Fatalf("%v, %v", got, err)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %v, want %v", i, got[i], want[i])
		}
	}
}
