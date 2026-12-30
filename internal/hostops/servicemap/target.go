package servicemap

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// maxRoutes bounds the routes of one web server.
const maxRoutes = 1000

// maxAllRoutes bounds the routes of all web servers together.
const maxAllRoutes = 2000

func itoa(n int) string { return strconv.Itoa(n) }

// target is where a web server sends a request, as its configuration
// names it.
type target struct {
	host     string // lower case, without brackets
	port     int
	socket   string // a Unix socket instead of host and port
	explicit bool   // the port was written
}

// parseTarget reads a target. kind gives the default port: http and
// upstream 80, https 443; the other protocols name their port.
func parseTarget(s, kind string) (target, bool) {
	scheme, rest, found := strings.Cut(s, "://")
	if !found {
		rest = s
	} else {
		kind = strings.ToLower(scheme)
	}
	if path, ok := strings.CutPrefix(rest, "unix:"); ok {
		path, _, _ = strings.Cut(path, ":")
		return target{socket: path}, strings.HasPrefix(path, "/")
	}
	if path, ok := strings.CutPrefix(rest, "unix/"); ok {
		return target{socket: path}, strings.HasPrefix(path, "/")
	}
	rest, after, _ := strings.Cut(rest, "/")
	if i := strings.IndexByte(after, '@'); i > 0 && !strings.Contains(after[:i], "/") && strings.Contains(rest, ":") {
		// A password with a slash: what stands before it is part of one.
		return target{}, false
	}
	rest, _, _ = strings.Cut(rest, "?")
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:] // an account in the address is never shown
	}
	t := target{port: 80}
	if kind == "https" || kind == "wss" || kind == "grpcs" {
		t.port = 443
	}
	host, port, err := net.SplitHostPort(rest)
	switch {
	case err == nil:
		if t.port = atoi(port); t.port <= 0 || t.port > 65535 {
			return target{}, false
		}
		t.explicit = true
	case strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]"):
		host = rest[1 : len(rest)-1]
	case strings.Contains(rest, ":"):
		return target{}, false
	default:
		host = rest
	}
	t.host = strings.ToLower(strings.TrimSuffix(host, "."))
	return t, validHost(t.host)
}

// validHost accepts an address or a name; names of containers may hold
// underscores.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return !strings.ContainsFunc(h, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	})
}

func (t target) show() string {
	switch {
	case t.socket != "":
		return clean(t.socket, 200)
	case t.host == "":
		return ""
	}
	return net.JoinHostPort(t.host, itoa(t.port))
}
