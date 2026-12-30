package servicemap

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
)

// listener is one open port in the network of the host.
type listener struct {
	proto   string
	addr    netip.Addr
	any     bool // every address of the addr's family
	both    bool // every address of both families
	port    int
	program string // known only for programs the account may inspect
}

func (l listener) covers(addr netip.Addr) bool {
	switch {
	case l.both:
		return true
	case l.any:
		return l.addr.Is4() == addr.Is4()
	}
	return l.addr == addr
}

func (l listener) scope() string {
	switch {
	case l.any || l.both:
		return "all"
	case l.addr.IsLoopback():
		return "local"
	}
	return "one"
}

func (l listener) address() string {
	if l.both {
		return "*"
	}
	return l.addr.String()
}

// parsePorts reads the lines of ss -lntup or of /proc/net.
func parsePorts(s *section) ([]listener, Status) {
	if s == nil {
		return nil, StatusTruncated
	}
	var out []listener
	seen := map[listener]bool{}
	status := s.status
	if s.skipped && status == StatusOK {
		status = StatusPartial
	}
	for _, line := range s.lines {
		f := strings.Fields(line)
		var l listener
		ok := false
		switch {
		case len(f) >= 2 && f[0] == "ss":
			if f[1] == "Netid" {
				continue
			}
			l, ok = parseSS(f[1:])
		case len(f) == 2:
			l, ok = parseProc(f[0], f[1])
		}
		if !ok {
			if status == StatusOK {
				status = StatusPartial
			}
			continue
		}
		if seen[l] {
			continue
		}
		if len(out) >= maxListeners {
			return out, StatusTruncated
		}
		seen[l] = true
		out = append(out, l)
	}
	return out, status
}

// parseSS reads "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",…))".
func parseSS(f []string) (listener, bool) {
	if len(f) < 6 || f[0] != "tcp" && f[0] != "udp" {
		return listener{}, false
	}
	l := listener{proto: f[0]}
	i := strings.LastIndexByte(f[4], ':')
	if i < 0 {
		return listener{}, false
	}
	host := strings.Trim(f[4][:i], "[]")
	host, _, _ = strings.Cut(host, "%")
	host = strings.TrimSuffix(host, "]")
	if l.port = atoi(f[4][i+1:]); l.port <= 0 || l.port > 65535 {
		return listener{}, false
	}
	if host == "*" {
		l.addr, l.any, l.both = netip.IPv6Unspecified(), true, true
	} else {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return listener{}, false
		}
		l.addr = addr.Unmap()
		l.any = l.addr.IsUnspecified()
		// Older versions write ":::80" and do not say whether the socket
		// takes IPv4 too; see parseProc.
		l.both = l.any && f[4][0] == ':'
	}
	if len(f) > 6 {
		if _, rest, ok := strings.Cut(strings.Join(f[6:], " "), `(("`); ok {
			name, _, _ := strings.Cut(rest, `"`)
			l.program = clean(name, 32)
		}
	}
	return l, true
}

// parseProc reads an address of /proc/net/{tcp,tcp6,udp,udp6}: groups of
// four bytes in host order (little endian on every platform served here).
func parseProc(kind, local string) (listener, bool) {
	proto, v6 := strings.CutSuffix(kind, "6")
	if proto != "tcp" && proto != "udp" {
		return listener{}, false
	}
	host, port, ok := strings.Cut(local, ":")
	raw, err := hex.DecodeString(host)
	p, perr := hex.DecodeString(port)
	if !ok || err != nil || perr != nil || len(p) != 2 || len(raw) != 4 && len(raw) != 16 || (len(raw) == 16) != v6 {
		return listener{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	addr, _ := netip.AddrFromSlice(raw)
	l := listener{proto: proto, addr: addr.Unmap(), port: int(p[0])<<8 | int(p[1])}
	l.any = l.addr.IsUnspecified()
	// The kernel table does not say whether an IPv6 socket takes IPv4 too.
	// Taking it as both never invents a missing listener.
	l.both = l.any && v6
	return l, l.port > 0
}

// address is one address of the host with its interface.
type address struct {
	dev    string
	prefix netip.Prefix
}

func parseAddresses(s *section) ([]address, Status) {
	if s == nil {
		return nil, StatusTruncated
	}
	var out []address
	for _, line := range s.lines[:min(len(s.lines), 512)] {
		dev, text, _ := strings.Cut(line, " ")
		if p, err := netip.ParsePrefix(text); err == nil {
			out = append(out, address{dev: dev, prefix: p})
		} else if a, err := netip.ParseAddr(text); err == nil {
			out = append(out, address{dev: dev, prefix: netip.PrefixFrom(a, a.BitLen())})
		}
	}
	return out, s.status
}

// parseHosts reads /etc/hosts: the first address of a name counts.
func parseHosts(s *section) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	if s == nil {
		return out
	}
	for _, line := range s.lines {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		for _, name := range f[1:] {
			name = strings.ToLower(name)
			if _, known := out[name]; !known {
				out[name] = addr
			}
		}
	}
	return out
}
