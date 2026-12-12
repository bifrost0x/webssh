package netpolicy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

type countingResolver struct {
	names map[string][]string
	calls atomic.Int32
}

func (c *countingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	c.calls.Add(1)
	return mapResolver(c.names).LookupNetIP(ctx, network, host)
}

type recordingDial struct{ addrs []string }

func (r *recordingDial) dial(_ context.Context, _, addr string) (net.Conn, error) {
	r.addrs = append(r.addrs, addr)
	return nil, errDialed
}

func newTestPolicy(t *testing.T, cfg Config) (*Policy, *recordingDial, *countingResolver) {
	t.Helper()
	rec := &recordingDial{}
	res := &countingResolver{names: map[string][]string{
		"lan.example":    {"192.168.1.5"},
		"mixed.example":  {"127.0.0.1", "192.168.1.5", "8.8.8.8"},
		"public.example": {"8.8.8.8"},
		"node.example":   {"100.100.100.10"},
	}}
	cfg.Dial, cfg.Resolver = rec.dial, res
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if cfg.Tailnet.InterfacePresent == nil {
		cfg.Tailnet.InterfacePresent = func(string) bool { return false }
	}
	cfg.Tailnet.Lookup = labRoutes.lookup
	if cfg.Tailnet.Interface == "" {
		cfg.Tailnet.Interface = "tailscale0"
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p, rec, res
}

var roles = []Role{RoleSSH, RoleSMB, RoleSOCKS, RoleProbe}

// ADR 0010: without BLOCK_INTERNAL_SSH nothing is restricted by class, for
// every role but SMB: remote hosts, the LAN, the WebSSH host itself and
// link-local addresses are all reachable.
func TestDefaultHasNoTargetRestriction(t *testing.T) {
	p, _, _ := newTestPolicy(t, Config{})
	for _, role := range []Role{RoleSSH, RoleSOCKS, RoleProbe} {
		for _, host := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1%eth0", "10.0.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "8.8.8.8", "lan.example"} {
			if _, err := p.Admit(t.Context(), role, host, 22); err != nil {
				t.Errorf("%s %s: %v", role, host, err)
			}
		}
	}
}

// BLOCK_INTERNAL_SSH=true is one rule set for every role; the allowance
// re-admits private networks but never loopback or link-local.
func TestBlockInternalAppliesToEveryRole(t *testing.T) {
	p, _, _ := newTestPolicy(t, Config{BlockInternal: true, AllowedInternal: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}})
	cases := map[string]bool{
		"127.0.0.1": false, "::1": false, "169.254.169.254": false, "0.0.0.0": false,
		"10.0.0.1": false, "100.64.0.1": false, "224.0.0.1": false, "::ffff:192.168.1.5": false,
		"fc00::1": false, "192.168.1.5": true, "lan.example": true, "8.8.8.8": true,
	}
	for _, role := range roles {
		for host, allowed := range cases {
			_, err := p.Admit(t.Context(), role, host, 22)
			if allowed != (err == nil) {
				t.Errorf("%s %s: allowed=%v, err=%v", role, host, allowed, err)
			}
			if err != nil && !fault.Is(err, fault.TargetBlocked) {
				t.Errorf("%s %s: code %s", role, host, fault.CodeOf(err))
			}
		}
	}
}

// The name is resolved once and the connection goes to the admitted
// addresses in turn, never to a refused candidate.
func TestDialUsesTheAdmittedAddress(t *testing.T) {
	p, rec, res := newTestPolicy(t, Config{BlockInternal: true, AllowedInternal: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}})
	if _, err := p.DialContext(t.Context(), RoleSSH, "tcp", "mixed.example:2222"); !errors.Is(err, errDialed) {
		t.Fatal(err)
	}
	if len(rec.addrs) != 2 || rec.addrs[0] != "192.168.1.5:2222" || rec.addrs[1] != "8.8.8.8:2222" || res.calls.Load() != 1 {
		t.Fatalf("dialed %v after %d lookups", rec.addrs, res.calls.Load())
	}
	adm, err := p.Admit(t.Context(), RoleSSH, "lan.example", 22)
	if err != nil || !adm.ViaAllowance || adm.Host != "lan.example" {
		t.Fatalf("admitted %+v, %v", adm, err)
	}
}

// A name with several addresses falls back to the next one when an
// address refuses, as net.Dialer does: "localhost" answers ::1 first while
// many servers listen on 127.0.0.1 only.
func TestDialFallsBackToTheNextAddress(t *testing.T) {
	var tried []string
	res := mapResolver{"localhost": {"::1", "127.0.0.1"}}
	p, err := New(Config{
		Resolver: res, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tailnet: Tailnet{Interface: "tailscale0", InterfacePresent: func(string) bool { return false }, Lookup: labRoutes.lookup},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			tried = append(tried, addr)
			if _, ok := ctx.Deadline(); !ok {
				t.Error("an attempt without its share of the deadline")
			}
			if addr == "[::1]:22" {
				return nil, errors.New("connection refused")
			}
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	conn, err := p.DialContext(ctx, RoleSSH, "tcp", "localhost:22")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if strings.Join(tried, " ") != "[::1]:22 127.0.0.1:22" {
		t.Fatalf("tried %q", tried)
	}
	// Every address failing reports the first failure.
	tried = nil
	if _, err := p.DialContext(ctx, RoleSSH, "tcp", "[::1]:22"); err == nil || err.Error() != "connection refused" || len(tried) != 1 {
		t.Fatalf("single address: %v %q", err, tried)
	}
}

// A relay whose name also points at a restricted address is refused, even
// when another address would answer first.
func TestRelayRefusedWhenAnyAddressIsRestricted(t *testing.T) {
	p, err := New(Config{
		Resolver: mapResolver{"relay.example": {"8.8.8.8", "127.0.0.1"}},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tailnet:  Tailnet{Interface: "tailscale0", InterfacePresent: func(string) bool { return true }, Lookup: labRoutes.lookup},
		Dial:     (&recordingDial{}).dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DialRelay(t.Context(), RoleSSH, "tcp", "relay.example:22"); !errors.Is(err, ErrTailnetRestricted) {
		t.Fatalf("relay: %v", err)
	}
}

// An address whose route cannot be read (IPv6 on a host without an IPv6
// route) is left out of a relay instead of refusing the name; a name with
// only such addresses stays refused.
func TestRelaySkipsAddressesWithoutRoute(t *testing.T) {
	noV6 := func(ctx context.Context, addr netip.Addr) (Route, error) {
		if addr.Is6() {
			return Route{}, errors.New("network is unreachable")
		}
		return Route{Interface: "eth0", Table: 254}, nil
	}
	rec := &recordingDial{}
	p, err := New(Config{
		Resolver: mapResolver{"relay.example": {"8.8.8.8", "2001:4860:4860::8888"}, "v6.example": {"2001:4860:4860::8888"}},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tailnet:  Tailnet{Interface: "tailscale0", InterfacePresent: func(string) bool { return true }, Lookup: noV6},
		Dial:     rec.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DialRelay(t.Context(), RoleSSH, "tcp", "relay.example:22"); !errors.Is(err, errDialed) || !slices.Equal(rec.addrs, []string{"8.8.8.8:22"}) {
		t.Fatalf("relay: %v, dialled %q", err, rec.addrs)
	}
	if _, err := p.DialRelay(t.Context(), RoleSSH, "tcp", "v6.example:22"); !errors.Is(err, ErrTailnetRestricted) {
		t.Fatalf("relay without any route: %v", err)
	}
	// A further jump host of a chain follows the same rule.
	if got, err := p.JumpDestination(t.Context(), "relay.example", 22, true); err != nil || got != "8.8.8.8" {
		t.Fatalf("further jump host: %q %v", got, err)
	}
	if _, err := p.JumpDestination(t.Context(), "v6.example", 22, true); !errors.Is(err, ErrTailnetRestricted) {
		t.Fatalf("further jump host without any route: %v", err)
	}
	// A caller that gave up gets its own error, not the relay refusal.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.relayAddresses(ctx, []Admitted{{Addr: netip.MustParseAddrPort("[2001:4860:4860::8888]:22")}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestAttemptContextSharesTheRemainingTime(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	attempt, done := attemptContext(ctx, 3)
	defer done()
	deadline, _ := attempt.Deadline()
	if left := time.Until(deadline); left > 11*time.Second || left < 9*time.Second {
		t.Fatalf("share %s", left)
	}
	short, cancelShort := context.WithTimeout(t.Context(), time.Second)
	defer cancelShort()
	attempt, done2 := attemptContext(short, 4)
	defer done2()
	if d, _ := attempt.Deadline(); d.After(time.Now().Add(1100 * time.Millisecond)) {
		t.Fatal("an attempt outlived its caller")
	}
	if last, _ := attemptContext(ctx, 1); last != ctx {
		t.Fatal("the last address did not get the rest")
	}
}

func TestDialRefusesMalformedRequests(t *testing.T) {
	p, rec, _ := newTestPolicy(t, Config{})
	for _, c := range []struct{ network, addr string }{
		{"udp", "8.8.8.8:22"}, {"tcp", "8.8.8.8"}, {"tcp", "8.8.8.8:0"}, {"tcp", "8.8.8.8:70000"},
		{"tcp", "8.8.8.8:x"}, {"tcp", "bad_name:22"}, {"tcp", ":22"},
	} {
		if _, err := p.DialContext(t.Context(), RoleSSH, c.network, c.addr); err == nil || errors.Is(err, errDialed) {
			t.Errorf("%s %s: %v", c.network, c.addr, err)
		}
	}
	if len(rec.addrs) != 0 {
		t.Fatalf("dialed %v", rec.addrs)
	}
}

func TestTailnetRuleInDialer(t *testing.T) {
	p, rec, _ := newTestPolicy(t, Config{Tailnet: Tailnet{InterfacePresent: func(string) bool { return true }}})
	for _, addr := range []string{"100.100.100.10:22", "[::ffff:100.100.100.10]:22", "node.example:22", "100.99.0.1:22"} {
		_, err := p.DialContext(t.Context(), RoleSSH, "tcp", addr)
		if !errors.Is(err, ErrTailnetRestricted) || !fault.Is(err, fault.TailnetRouteRestricted) {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// A loopback target is fine, a loopback relay is not.
	if _, err := p.DialContext(t.Context(), RoleSSH, "tcp", "127.0.0.1:22"); !errors.Is(err, errDialed) {
		t.Errorf("loopback target: %v", err)
	}
	for _, dial := range []func() error{
		func() error { _, err := p.DialRelay(t.Context(), RoleSSH, "tcp", "127.0.0.1:22"); return err },
		func() error { _, err := p.DialContext(t.Context(), RoleSOCKS, "tcp", "127.0.0.1:1080"); return err },
	} {
		if err := dial(); !errors.Is(err, ErrTailnetRestricted) {
			t.Errorf("loopback relay: %v", err)
		}
	}
	if _, err := p.JumpDestination(t.Context(), "box.tail1234.ts.net", 22, false); !errors.Is(err, ErrTailnetRestricted) {
		t.Errorf("MagicDNS behind a jump host: %v", err)
	}
	if _, err := p.SOCKSDestination(t.Context(), "box.tail1234.ts.net", 22, true); !errors.Is(err, ErrTailnetRestricted) {
		t.Errorf("MagicDNS behind SOCKS5: %v", err)
	}
	if len(rec.addrs) != 1 {
		t.Fatalf("dialed %v", rec.addrs)
	}
}

// The tailnet rule is about SSH: SMB servers on tailnet nodes stay
// reachable while it is on, as in the Python release.
func TestTailnetRuleLeavesSMB(t *testing.T) {
	p, rec, _ := newTestPolicy(t, Config{Tailnet: Tailnet{InterfacePresent: func(string) bool { return true }}})
	for _, addr := range []string{"100.100.100.10:445", "node.example:445"} {
		if _, err := p.DialContext(t.Context(), RoleSSH, "tcp", addr); !errors.Is(err, ErrTailnetRestricted) {
			t.Fatalf("SSH to %s: %v", addr, err)
		}
		adm, err := p.Admit(t.Context(), RoleSMB, strings.Split(addr, ":")[0], 445)
		if err != nil || adm.Addr.Addr() != netip.MustParseAddr("100.100.100.10") {
			t.Errorf("SMB to %s: %+v, %v", addr, adm, err)
		}
		if _, err := p.DialContext(t.Context(), RoleSMB, "tcp", addr); !errors.Is(err, errDialed) {
			t.Errorf("SMB dial to %s: %v", addr, err)
		}
	}
	if len(rec.addrs) != 2 {
		t.Fatalf("dialed %v", rec.addrs)
	}
}

func TestDestinations(t *testing.T) {
	p, _, _ := newTestPolicy(t, Config{BlockInternal: true, JumpRemoteDNS: []string{"only-remote.corp"}})
	if got, err := p.JumpDestination(t.Context(), "Public.Example.", 22, false); err != nil || got != "8.8.8.8" {
		t.Errorf("resolvable name is pinned: %q, %v", got, err)
	}
	if got, err := p.JumpDestination(t.Context(), "only-remote.corp", 22, false); err != nil || got != "only-remote.corp" {
		t.Errorf("allowlisted name goes to the bastion: %q, %v", got, err)
	}
	if _, err := p.JumpDestination(t.Context(), "elsewhere.corp", 22, false); !fault.Is(err, fault.TargetBlocked) {
		t.Errorf("name outside the allowlist: %v", err)
	}
	if _, err := p.SOCKSDestination(t.Context(), "fe80::1%eth0", 22, true); !fault.Is(err, fault.InvalidValue) {
		t.Errorf("scoped address through SOCKS5: %v", err)
	}
	if _, err := p.SOCKSDestination(t.Context(), "lan.example", 0, true); !fault.Is(err, fault.InvalidValue) {
		t.Errorf("port 0: %v", err)
	}
}

func TestResolveHonoursContext(t *testing.T) {
	p, _, _ := newTestPolicy(t, Config{})
	p.cfg.Resolver = cancelledResolver{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Admit(ctx, RoleSSH, "lan.example", 22); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

type cancelledResolver struct{}

func (cancelledResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	return nil, ctx.Err()
}

func TestNewValidatesConfiguration(t *testing.T) {
	for name, cfg := range map[string]Config{
		"public network":   {AllowedInternal: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}},
		"loopback":         {AllowedInternal: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
		"host bits":        {AllowedInternal: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/8")}},
		"wider than 10/8":  {AllowedInternal: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/7")}},
		"IP in allowlist":  {JumpRemoteDNS: []string{"10.0.0.1"}},
		"not canonical":    {SOCKSRemoteDNS: []string{"Upper.Example"}},
		"invalid hostname": {SOCKSRemoteDNS: []string{"bad_name"}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(Config{AllowedInternal: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd00::/8")}}); err != nil {
		t.Fatal(err)
	}
}

func FuzzCanonicalHost(f *testing.F) {
	for _, s := range []string{"Example.COM.", "[::1]", "fe80::1%eth0", "::ffff:1.2.3.4", "a..b", " x ", "bücher.de", "1.2.3.4"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := CanonicalHost(in)
		if err != nil || strings.Contains(out, "%") {
			// A scope is taken verbatim, as Python does, so it may end in
			// characters a second pass strips.
			return
		}
		again, err := CanonicalHost(out)
		if err != nil || again != out {
			t.Fatalf("not idempotent: %q -> %q -> %q, %v", in, out, again, err)
		}
	})
}

// Every jump host after the first is a relay as well: its address must
// pass the relay rule, and a name it would resolve itself is refused while
// the tailnet rule applies.
func TestJumpRelayDestination(t *testing.T) {
	p, _, _ := newTestPolicy(t, Config{Tailnet: Tailnet{InterfacePresent: func(string) bool { return true }}})
	for _, host := range []string{"127.0.0.1", "only-remote.corp"} {
		if _, err := p.JumpDestination(t.Context(), host, 22, true); !errors.Is(err, ErrTailnetRestricted) {
			t.Errorf("relay %s: %v", host, err)
		}
		if _, err := p.JumpDestination(t.Context(), host, 22, false); err != nil {
			t.Errorf("target %s: %v", host, err)
		}
	}
	if got, err := p.JumpDestination(t.Context(), "fe80::1%eth0", 22, false); err != nil || got != "fe80::1" {
		t.Errorf("zone must not be sent to a relay: %q %v", got, err)
	}
}

// SMB never reaches loopback, link-local, multicast, unspecified, reserved
// or other non-global special addresses, with or without
// BLOCK_INTERNAL_SSH; private and shared (tailnet) addresses stay
// reachable. One refused DNS answer refuses the whole name.
func TestSMBRefusesHostClassesAlways(t *testing.T) {
	for _, block := range []bool{false, true} {
		cfg := Config{BlockInternal: block}
		if block {
			cfg.AllowedInternal = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10")}
		}
		p, rec, res := newTestPolicy(t, cfg)
		res.names["meta.example"] = []string{"8.8.8.8", "169.254.169.254"}
		res.names["loop.example"] = []string{"::1", "8.8.8.8"}
		res.names["v6.example"] = []string{"2606:4700::1111", "fe80::1"}
		cases := map[string]bool{
			"127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1%eth0": false,
			"0.0.0.0": false, "::": false, "224.0.0.1": false, "ff02::1": false, "240.0.0.1": false,
			"192.0.2.10": false, "198.18.0.1": false, "2001:db8::1": false, "::ffff:192.168.1.5": false,
			"::ffff:127.0.0.1": false, "2130706433": false,
			"mixed.example": false, "meta.example": false, "loop.example": false, "v6.example": false,
			"192.168.1.5": true, "100.100.100.10": true, "8.8.8.8": true, "2606:4700::1111": true,
			"lan.example": true, "public.example": true, "node.example": true,
		}
		if !block {
			cases["10.0.0.1"], cases["fc00::1"] = true, true
		}
		for host, allowed := range cases {
			adm, err := p.Admit(t.Context(), RoleSMB, host, 445)
			if allowed != (err == nil) {
				t.Errorf("block=%v %s: allowed=%v, admitted %v, err=%v", block, host, allowed, adm.Addr, err)
			}
			if err != nil && !fault.Is(err, fault.TargetBlocked) {
				t.Errorf("block=%v %s: code %s", block, host, fault.CodeOf(err))
			}
		}
		if _, err := p.DialContext(t.Context(), RoleSMB, "tcp", "meta.example:445"); !fault.Is(err, fault.TargetBlocked) || len(rec.addrs) != 0 {
			t.Errorf("block=%v: dial of a name with a refused answer: %v, dialed %v", block, err, rec.addrs)
		}
	}
	// SSH keeps the documented default: the first answer wins.
	p, _, _ := newTestPolicy(t, Config{})
	if adm, err := p.Admit(t.Context(), RoleSSH, "mixed.example", 22); err != nil || adm.Addr.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("SSH mixed.example: %+v %v", adm, err)
	}
}
