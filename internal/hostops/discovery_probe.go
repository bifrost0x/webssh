package hostops

import (
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
)

type probeOutcome struct {
	state  string // ssh, closed, blocked
	banner Banner
}

// probe connects under the network policy, reads the greeting and closes.
// It never sends anything.
func (s *Scanner) probe(ctx context.Context, t target) probeOutcome {
	dctx, cancel := context.WithTimeout(ctx, scanConnectTimeout)
	conn, err := s.Dialer.DialProbe(dctx, t.addr.String(), t.port)
	cancel()
	if err != nil {
		if refusedByPolicy(err) {
			return probeOutcome{state: "blocked"}
		}
		return probeOutcome{state: "closed"}
	}
	raw := readGreeting(ctx, conn, scanBannerLimit, scanBannerTimeout, func(b []byte) bool {
		return slices.Contains(b, '\n')
	})
	if b, ok := DescribeBanner(raw); ok {
		// Only SSH servers are results; other listeners are not reported.
		return probeOutcome{state: "ssh", banner: b}
	}
	return probeOutcome{state: "closed"}
}

func refusedByPolicy(err error) bool {
	code := fault.CodeOf(err)
	return code == fault.TargetBlocked || code == fault.TailnetRouteRestricted || code == fault.InvalidValue
}

var reverseName = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

func (s *Scanner) name(ctx context.Context, addr netip.Addr) *string {
	if s.Resolver == nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, scanReverseTimeout)
	defer cancel()
	names, err := s.Resolver.LookupAddr(rctx, addr.String())
	if err != nil || len(names) == 0 {
		return nil
	}
	name := strings.TrimRight(names[0], ".")
	if !reverseName.MatchString(name) {
		return nil
	}
	return &name
}
