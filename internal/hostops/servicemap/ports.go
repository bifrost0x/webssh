package servicemap

import (
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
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
	unit    string // the systemd service, known for every account
	box     string // the ID of the container it runs in
	user    string // the account under whose login manager it runs
	pid     int    // its process, known together with program
	uid     string // the account that opened it
	account string // the name of that account
}

// name is what the listener is called: the service, which tells two
// programs of one interpreter apart, or else the program.
func (l listener) name() string {
	switch {
	case l.program == "docker-proxy":
		return ""
	case l.unit != "":
		return l.unit
	case l.program != "":
		return l.program
	case l.box != "":
		return "container " + l.box[:12]
	}
	return l.account
}

// services lists the programs of every service.
func parseServices(s *section) map[string][]string {
	out := map[string][]string{}
	if s == nil {
		return out
	}
	for _, line := range s.lines[:min(len(s.lines), maxServices)] {
		group, program, ok := strings.Cut(line, " ")
		unit, box, _ := parseGroup(group)
		if ok && unit != "" && box == "" && !slices.Contains(shells, program) && !slices.Contains(out[unit], program) && len(out[unit]) < maxServicePrograms {
			out[unit] = append(out[unit], program)
		}
	}
	return out
}

// shells only start the program of a service.
var shells = []string{"sh", "bash", "dash", "ash", "busybox"}

func parseAccounts(s *section) map[string]string {
	out := map[string]string{}
	if s == nil {
		return out
	}
	for _, line := range s.lines[:min(len(s.lines), maxServices)] {
		// Services of root say nothing by their account.
		if uid, name, ok := strings.Cut(line, " "); ok && uid != "0" {
			out[uid] = clean(name, 64)
		}
	}
	return out
}

// parseGroup reads the control group of a socket: the container or the
// service whose process opened it. What runs under the manager of a login
// carries the number of that account, since every user can name services
// and groups there at will: "nginx@1000" is not the nginx of the system.
func parseGroup(path string) (unit, box, user string) {
	for part := range strings.SplitSeq(path, "/") {
		if rest, ok := strings.CutPrefix(part, "user@"); ok && user == "" {
			if uid, ok := strings.CutSuffix(rest, ".service"); ok && isAccount(uid) {
				user = uid
				continue
			}
		}
		id := strings.TrimSuffix(part, ".scope")
		if i := strings.LastIndexByte(id, '-'); i >= 0 {
			id = id[i+1:]
		}
		if fullID(id) {
			unit, box = "", id
		} else if name := unitName(part); name != "" && box == "" {
			unit = name
			if user != "" {
				unit += "@" + user
			}
		}
	}
	return unit, box, user
}

// unitName is the name of a service without its instance. The manager of
// a login is no service of its own.
func unitName(s string) string {
	name, ok := strings.CutSuffix(s, ".service")
	if !ok {
		// OpenRC names its groups the other way round.
		if name, ok = strings.CutPrefix(s, "openrc."); !ok {
			return ""
		}
	}
	name = strings.TrimPrefix(name, "snap.")
	name, _, _ = strings.Cut(name, "@")
	if name == "user" {
		return ""
	}
	return clean(strings.ReplaceAll(name, `\x2d`, "-"), 64)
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
		case len(f) == 2 || len(f) == 3:
			l, ok = parseProc(f[0], f[1])
			if len(f) == 3 && isAccount(f[2]) {
				l.uid = f[2]
			}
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
	l.details(strings.Join(f[min(6, len(f)):], " "))
	return l, true
}

// holder is one process of a socket as ss writes it. The kernel keeps 15
// bytes of a name, so the longest name that fits is the whole one, whatever
// the name itself imitates.
var holder = regexp.MustCompile(`^\("(.{0,15})",pid=(\d+),fd=\d+\),?`)

// details reads what ss tells about the holder: the processes, then the
// account and at the end the control group. Users choose the names of their
// processes and groups, so the parts are taken off one after the other.
func (l *listener) details(s string) {
	if users, ok := strings.CutPrefix(s, "users:("); ok {
		first := true
		for m := holder.FindStringSubmatch(users); m != nil; m = holder.FindStringSubmatch(users) {
			if first {
				l.program, l.pid = clean(m[1], 32), max(0, atoi(m[2]))
				first = false
			}
			users = users[len(m[0]):]
		}
		if first {
			// Versions of long ago write the numbers without a label.
			name, _, _ := strings.Cut(strings.TrimPrefix(users, `("`), `"`)
			l.program = clean(name, 32)
		}
		s = users
	}
	s, group, _ := strings.Cut(s, "cgroup:")
	group, _, _ = strings.Cut(group, " ")
	l.unit, l.box, l.user = parseGroup(group)
	for f := range strings.FieldsSeq(s) {
		if uid, ok := strings.CutPrefix(f, "uid:"); ok && isAccount(uid) {
			l.uid = uid
		}
	}
}

func isNumber(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// isAccount reports whether s is the number of an account other than root.
// Those of a directory service take the whole range.
func isAccount(s string) bool {
	n, err := strconv.ParseUint(s, 10, 32)
	return err == nil && n > 0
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
