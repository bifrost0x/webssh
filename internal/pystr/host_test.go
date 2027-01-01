package pystr

import (
	json "encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"
)

// CanonicalHost must agree with canonicalize_hostname of the Python
// release; the vectors of internal/netpolicy are taken from it and hold
// internationalized names.
func TestCanonicalHostMatchesPython(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../netpolicy/testdata/python_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Canonical []struct {
			In  string `json:"in"`
			OK  bool   `json:"ok"`
			Out string `json:"out"`
		} `json:"canonical"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	idna := 0
	for _, c := range v.Canonical {
		got, _, err := CanonicalHost(c.In)
		if ok := err == nil; ok != c.OK || ok && got != c.Out {
			t.Errorf("%+q: Go %q %v, Python %q %v", c.In, got, err, c.Out, c.OK)
		}
		if c.OK && c.In != c.Out && strings.HasPrefix(c.Out, "xn--") {
			idna++
		}
	}
	if idna == 0 {
		t.Fatal("no internationalized names among the vectors")
	}
}

// CanonicalHost keeps Python's scope rule; ScopeAllowed is the narrower
// rule for dialing and host-key identity.
func TestScopes(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]struct {
		canonical string
		dialable  bool
	}{
		"fe80::1%eth0":     {"fe80::1%eth0", true},
		"[FE80::A%wlp2s0]": {"fe80::a%wlp2s0", true},
		"2001:db8::5%eth0": {"2001:db8::5%eth0", false},
		"fe80::1%a b":      {"fe80::1%a b", false},
		"::ffff:1.2.3.4%x": {"::ffff:1.2.3.4%x", false},
		"2001:db8::1":      {"2001:db8::1", true},
	} {
		got, addr, err := CanonicalHost(in)
		if err != nil || got != want.canonical || !addr.IsValid() {
			t.Errorf("CanonicalHost(%q) = %q, %v, %v; want %q", in, got, addr, err, want.canonical)
			continue
		}
		if ScopeAllowed(addr) != want.dialable {
			t.Errorf("ScopeAllowed(%q) = %v, want %v", in, !want.dialable, want.dialable)
		}
	}
	// White space that only the removed dots or brackets kept inside the scope.
	for _, in := range []string{"::%\x8c\x88 .", "fe80::1%eth0 .", "[fe80::1%eth0 ]", "[fe80::1%eth0. ]", "fe80::1%\u00a0."} {
		if got, _, err := CanonicalHost(in); !errors.Is(err, ErrHostFormat) {
			t.Errorf("CanonicalHost(%q) = %q, %v; want ErrHostFormat", in, got, err)
		}
	}
	for _, in := range []string{"fe80::1%a%b", "fe80::1%a/b", "fe80::1%"} {
		if got, _, err := CanonicalHost(in); !errors.Is(err, ErrHostFormat) {
			t.Errorf("CanonicalHost(%q) = %q, %v; want ErrHostFormat", in, got, err)
		}
	}
	for _, in := range []string{"", " \t", "[]", "..."} {
		if _, _, err := CanonicalHost(in); !errors.Is(err, ErrHostRequired) {
			t.Errorf("CanonicalHost(%q) = %v; want ErrHostRequired", in, err)
		}
	}
}

func FuzzCanonicalHost(f *testing.F) {
	for _, s := range []string{"Example.COM.", "[::1]", "bücher.de", "fe80::1%eth0", " 10.0.0.1 ", "::%\x8c\x88 ."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, addr, err := CanonicalHost(in)
		if err != nil {
			return
		}
		again, addr2, err := CanonicalHost(out)
		if err != nil || again != out || addr != addr2 {
			t.Fatalf("not idempotent: %q -> %q -> %q, %v", in, out, again, err)
		}
	})
}
