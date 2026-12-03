package config

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/pystr"
)

type primitiveCase struct {
	Fn     string `json:"fn"`
	Arg    string `json:"arg"`
	Result any    `json:"result"`
}

// goPrimitive evaluates fn as the Python release did in its probe. skip
// is true where Go knowingly answers differently.
func goPrimitive(fn, arg string) (result any, skip bool) {
	switch fn {
	case "int":
		if v, ok := pyInt(arg); ok {
			return v.String(), false
		}
		return nil, false
	case "strip":
		return pystr.Strip(arg), false
	case "lower":
		return pyLower(arg), false
	case "ip_address":
		if a, err := pyIPAddress(arg); err == nil {
			return a.String(), false
		}
		return nil, false
	case "ip_network":
		if n, err := pyIPNetwork(arg); err == nil {
			return n.String(), false
		}
		return nil, false
	case "repr":
		return pyRepr(arg), false
	case "path":
		return pyPath(arg), false
	case "urlsplit":
		u, err := pyURLSplit(arg)
		if err != nil {
			return nil, false
		}
		var port any = "error"
		if p, err := u.port(); err == nil {
			port = float64(p)
		}
		return []any{u.scheme, u.netloc, u.path, u.query, u.fragment, u.hostname(), u.hasCredentials(), port}, false
	case "tailscale":
		host, port, err := tailscaleTarget(arg)
		if err != nil {
			return nil, false
		}
		return []any{host, float64(port)}, false
	case "remote_dns":
		names, err := remoteDNSAllowlist(arg, "X")
		if err != nil {
			return nil, false
		}
		return toAny(names), false
	case "internal_networks":
		nets, err := internalNetworkAllowlist(arg)
		if err != nil {
			return nil, false
		}
		out := []any{}
		for _, n := range nets {
			out = append(out, n.String())
		}
		return out, false
	}
	panic("unknown primitive " + fn)
}

func toAny(v []string) []any {
	out := make([]any, 0, len(v))
	for _, s := range v {
		out = append(out, s)
	}
	return out
}

func checkPrimitive(t *testing.T, c primitiveCase) bool {
	t.Helper()
	got, skip := goPrimitive(c.Fn, c.Arg)
	if skip {
		return true
	}
	if canonicalJSON(got) != canonicalJSON(c.Result) {
		t.Errorf("%s(%q): Go %s, Python %s", c.Fn, c.Arg, canonicalJSON(got), canonicalJSON(c.Result))
		return false
	}
	return true
}

const primitiveVectors = "python_primitives.jsonl"

// TestPythonPrimitiveVectors compares the Python string, number, address
// and URL operations with the answers of CPython that are checked in.
func TestPythonPrimitiveVectors(t *testing.T) {
	cases := readJSONLines[primitiveCase](t, primitiveVectors)
	if len(cases) < 1000 {
		t.Fatalf("only %d vectors", len(cases))
	}
	failures := 0
	for _, c := range cases {
		if !checkPrimitive(t, c) {
			if failures++; failures > 30 {
				t.Fatal("too many mismatches")
			}
		}
	}
}
