package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// ErrTailnetRestricted is the cause of every refusal by the tailnet rule.
// Its code is tailscale_route_restricted, as in the Python release; the
// frontend shows its own hint for it.
var ErrTailnetRestricted = errors.New("netpolicy: tailnet route restricted")

// Refusals. The messages are those of the Python release.
var (
	errBlocked    = fault.New(fault.TargetBlocked, "Connections to this address are not allowed.")
	errUnresolved = fault.New(fault.Unreachable, "Host could not be resolved.")
	errPort       = fault.New(fault.InvalidValue, "Port must be between 1 and 65535.")
	errScoped     = fault.New(fault.InvalidValue, "Scoped addresses cannot be used through a SOCKS5 proxy.")
	errNetwork    = fault.New(fault.InvalidRequest, "Only TCP connections are supported.")
)

func tailnetRefusal(message string) error {
	return fault.Wrap(fault.TailnetRouteRestricted, ErrTailnetRestricted, message)
}

const (
	msgTailnetTarget = "This target is on the tailnet and requires Tailscale SSH."
	msgTailnetRelay  = "A proxy or jump host on the WebSSH host itself, or one whose route cannot be determined, would use the Tailscale node identity."
	msgTailnetName   = "This name resolves to the tailnet and requires Tailscale SSH."
)

// Resolver resolves host names; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Lookup resolves host with r. An IPv4 answer comes back in its plain
// form: the resolver of the standard library answers a name from
// /etc/hosts with the IPv4-mapped form (::ffff:a.b.c.d), which connects
// to the same IPv4 address, and the policy decides on that address. A
// mapped literal the user enters is not touched by this; it stays
// refused under BLOCK_INTERNAL_SSH.
func Lookup(ctx context.Context, r Resolver, host string) ([]netip.Addr, error) {
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
	return addrs, err
}

// Config is the network policy. The zero value is the default of every
// installation: no target restriction (ADR 0010) and the tailnet rule
// with the interface named by Tailnet.Interface.
type Config struct {
	// BlockInternal is BLOCK_INTERNAL_SSH: refuse every address that is
	// not public, for the roles ssh, smb and socks alike.
	BlockInternal bool
	// AllowedInternal is SSH_ALLOWED_INTERNAL_NETWORKS: private networks
	// that stay reachable while BlockInternal is set.
	AllowedInternal []netip.Prefix
	// JumpRemoteDNS and SOCKSRemoteDNS are PROXY_JUMP_REMOTE_DNS_ALLOWLIST
	// and SOCKS_REMOTE_DNS_ALLOWLIST: names a relay may resolve itself
	// while BlockInternal is set.
	JumpRemoteDNS  []string
	SOCKSRemoteDNS []string
	Tailnet        Tailnet

	// Resolver and Dial default to the standard library.
	Resolver Resolver
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger   *slog.Logger
	// Audit, when set, records every address that only AllowedInternal
	// admitted in the security audit log as well.
	Audit Auditor
}

// Auditor writes security events (provided by internal/audit).
type Auditor interface {
	Security(event string, kv ...any)
}

// Policy admits outbound targets and dials only admitted addresses. It is
// safe for concurrent use.
type Policy struct {
	cfg Config
}

// New validates cfg and returns the policy.
func New(cfg Config) (*Policy, error) {
	for _, p := range cfg.AllowedInternal {
		if !p.IsValid() || p != p.Masked() || !slices.ContainsFunc(allowlistable, func(a netip.Prefix) bool {
			return a.Addr().BitLen() == p.Addr().BitLen() && a.Bits() <= p.Bits() && a.Contains(p.Addr())
		}) {
			return nil, fmt.Errorf("netpolicy: allowed internal network %s is not inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 or fc00::/7", p)
		}
	}
	for _, list := range [][]string{cfg.JumpRemoteDNS, cfg.SOCKSRemoteDNS} {
		for _, name := range list {
			canonical, err := CanonicalHost(name)
			if _, isIP := parsePythonAddr(canonical); err != nil || isIP || canonical != name {
				return nil, fmt.Errorf("netpolicy: remote DNS allowlist entry %q is not a canonical host name", name)
			}
		}
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.Dial == nil {
		cfg.Dial = (&net.Dialer{}).DialContext
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Policy{cfg: cfg}, nil
}

// Admitted is a target the policy allows: the canonical host and the one
// address to connect to.
type Admitted struct {
	Host string
	Addr netip.AddrPort
	// ViaAllowance is set when only SSH_ALLOWED_INTERNAL_NETWORKS admitted
	// the address.
	ViaAllowance bool
}

// Admit resolves host once and returns the first address the policy
// allows. Every refusal is a *fault.Error with TargetBlocked,
// TailnetRouteRestricted (wrapping ErrTailnetRestricted) for the tailnet
// rule, Unreachable for a name that
// does not resolve, or InvalidValue for a malformed host or port.
func (p *Policy) Admit(ctx context.Context, role Role, host string, port int) (Admitted, error) {
	all, err := p.AdmitAll(ctx, role, host, port)
	if err != nil {
		return Admitted{}, err
	}
	p.noteAllowance(ctx, role, all[0])
	return all[0], nil
}

// AdmitAll is Admit with every allowed address of host, in the order of
// the resolver and without repeats, so that a caller can fall back to the
// next one as the dialer of the standard library does. Each address passed
// the same checks; the name is resolved once. Callers record the address
// they use with noteAllowance.
func (p *Policy) AdmitAll(ctx context.Context, role Role, host string, port int) ([]Admitted, error) {
	canonical, err := CanonicalHost(host)
	if err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, errPort
	}
	// The tailnet rule is about SSH to tailnet nodes, whose tailssh
	// authorizes the WebSSH node instead of the offered credential; SMB
	// servers are not subject to it, as in the Python release
	// (smb_network_policy.py).
	return p.admit(ctx, canonical, port, role)
}

// noteAllowance records an address that only SSH_ALLOWED_INTERNAL_NETWORKS
// admitted, before it is used.
func (p *Policy) noteAllowance(ctx context.Context, role Role, adm Admitted) {
	if !adm.ViaAllowance {
		return
	}
	kv := []any{"role", admissionRole(ctx, role), "host", adm.Host, "ip", adm.Addr.Addr().String(), "port", int(adm.Addr.Port())}
	p.cfg.Logger.InfoContext(ctx, "SSH target admitted by internal network allowlist", kv...)
	if p.cfg.Audit != nil {
		p.cfg.Audit.Security("SSH_INTERNAL_ALLOWLIST_ADMITTED", kv...)
	}
}

func (p *Policy) decide(addr netip.Addr) (allowed, viaAllowance bool) {
	if !p.cfg.BlockInternal || !Internal(addr) {
		return true, false
	}
	if allowlisted(addr, p.cfg.AllowedInternal) {
		return true, true
	}
	return false, false
}

func (p *Policy) admit(ctx context.Context, canonical string, port int, role Role) ([]Admitted, error) {
	tailnetRule := role != RoleSMB
	if literal, ok := policyAddr(canonical); ok {
		if role == RoleSMB && SMBRefused(literal) {
			return nil, errBlocked
		}
		allowed, via := p.decide(literal)
		if !allowed {
			return nil, errBlocked
		}
		if tailnetRule && p.cfg.Tailnet.targetRestricted(ctx, literal) {
			return nil, tailnetRefusal(msgTailnetTarget)
		}
		return []Admitted{{Host: canonical, Addr: netip.AddrPortFrom(literal, uint16(port)), ViaAllowance: via}}, nil // #nosec G115 -- port checked by the caller
	}
	candidates, err := Lookup(ctx, p.cfg.Resolver, canonical)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fault.Wrap(errUnresolved.Code, err, errUnresolved.Message)
	}
	if role == RoleSMB && slices.ContainsFunc(candidates, func(a netip.Addr) bool {
		allowed, _ := p.decide(a)
		return a.IsValid() && (!allowed || SMBRefused(a))
	}) {
		// One refused answer refuses the name: a name on the SMB allowlist
		// that also points at the WebSSH host or a metadata service is not
		// trusted for its other answers either.
		return nil, errBlocked
	}
	var seen []netip.Addr
	var out []Admitted
	tailnet := false
	for _, addr := range candidates {
		if !addr.IsValid() || slices.Contains(seen, addr) {
			continue
		}
		seen = append(seen, addr)
		allowed, via := p.decide(addr)
		if !allowed {
			continue
		}
		if tailnetRule && p.cfg.Tailnet.targetRestricted(ctx, addr) {
			tailnet = true
			continue
		}
		out = append(out, Admitted{Host: canonical, Addr: netip.AddrPortFrom(addr, uint16(port)), ViaAllowance: via}) // #nosec G115 -- port checked by the caller
	}
	if len(out) > 0 {
		return out, nil
	}
	if tailnet {
		return nil, tailnetRefusal(msgTailnetTarget)
	}
	return nil, errBlocked
}

// DialContext connects to the target named by addr ("host:port") after
// admitting it, to the admitted address only. A SOCKS5 proxy (RoleSOCKS)
// is a relay and passes the relay rule as well.
func (p *Policy) DialContext(ctx context.Context, role Role, network, addr string) (net.Conn, error) {
	return p.dial(ctx, role, network, addr, role == RoleSOCKS)
}

// DialRelay connects to a jump host or SOCKS5 proxy: like DialContext,
// and the tailnet relay rule applies to the admitted address.
func (p *Policy) DialRelay(ctx context.Context, role Role, network, addr string) (net.Conn, error) {
	return p.dial(ctx, role, network, addr, true)
}

// relayAddresses applies the relay rule to every address of a jump host
// or SOCKS5 proxy, not only the one that happens to answer: one that falls
// under it refuses the relay. An address whose route cannot be read (an
// IPv6 address on a host without an IPv6 route) is left out instead, as
// it could not be reached either; the relay is refused when none is left.
func (p *Policy) relayAddresses(ctx context.Context, all []Admitted) ([]Admitted, error) {
	kept := make([]Admitted, 0, len(all))
	for _, a := range all {
		restricted, known := p.cfg.Tailnet.relayRoute(ctx, a.Addr.Addr())
		if restricted {
			return nil, tailnetRefusal(msgTailnetRelay)
		}
		if known {
			kept = append(kept, a)
		}
	}
	if len(kept) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err // the lookups failed because the caller gave up
		}
		return nil, tailnetRefusal(msgTailnetRelay)
	}
	return kept, nil
}

func (p *Policy) dial(ctx context.Context, role Role, network, addr string, relay bool) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errNetwork
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fault.Wrap(fault.InvalidValue, err, "Invalid host format.")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, errPort
	}
	all, err := p.AdmitAll(ctx, role, host, port)
	if err != nil {
		return nil, err
	}
	if relay {
		if all, err = p.relayAddresses(ctx, all); err != nil {
			return nil, err
		}
	}
	// The addresses are tried in turn, as net.Dialer does for a name:
	// "localhost" answers ::1 first while many servers listen on 127.0.0.1
	// only.
	var firstErr error
	for i, adm := range all {
		p.noteAllowance(ctx, role, adm)
		attempt, cancel := attemptContext(ctx, len(all)-i)
		conn, err := p.cfg.Dial(attempt, "tcp", adm.Addr.String())
		cancel()
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, firstErr
}

// minAttempt is the least time an address gets before the next is tried.
const minAttempt = 2 * time.Second

// attemptContext gives one of the remaining addresses its share of the
// time left, at least minAttempt, so an address that never answers does
// not use up the time of the others. The last address gets the rest.
func attemptContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remaining <= 1 {
		return ctx, func() {}
	}
	share := max(time.Until(deadline)/time.Duration(remaining), minAttempt)
	return context.WithTimeout(ctx, share)
}
