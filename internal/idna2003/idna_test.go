package idna2003

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// The vectors and digests of the Python release (CPython's idna codec)
// are recorded under testdata.
type vector struct {
	In  string  `json:"in"`
	Out *string `json:"out"`
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/python_vectors.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []vector
	for line := range bytes.SplitSeq(bytes.TrimSpace(raw), []byte("\n")) {
		var v vector
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		out = append(out, v)
	}
	if len(out) < 10000 {
		t.Fatalf("vector file is incomplete: %d vectors", len(out))
	}
	return out
}

func check(t *testing.T, in string, want *string) {
	t.Helper()
	got, err := Encode(in)
	switch {
	case want == nil && err == nil:
		t.Errorf("%+q: Go %q, Python refuses", in, got)
	case want != nil && err != nil:
		t.Errorf("%+q: Go refuses (%v), Python %q", in, err, *want)
	case want != nil && got != *want:
		t.Errorf("%+q: Go %q, Python %q", in, got, *want)
	case err != nil && !errors.Is(err, ErrInvalid):
		t.Errorf("%+q: error %v is not ErrInvalid", in, err)
	}
}

func TestVectorsMatchPython(t *testing.T) {
	t.Parallel()
	refused := 0
	for _, v := range loadVectors(t) {
		check(t, v.In, v.Out)
		if v.Out == nil {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("the corpus has no refused names")
	}
}

func TestKnownNames(t *testing.T) {
	t.Parallel()
	ok := func(s string) *string { return &s }
	for in, want := range map[string]*string{
		"":                      ok(""),
		"Example.COM":           ok("Example.COM"),
		"bücher.example":        ok("xn--bcher-kva.example"),
		"BÜCHER.example":        ok("xn--bcher-kva.example"),
		"münchen\u3002de":       ok("xn--mnchen-3ya.de"),
		"ü.":                    ok("xn--tda."),
		"中文.cn":                 ok("xn--fiq228c.cn"),
		"stra\u00dfe.de":        ok("strasse.de"),
		"a\u00adb.de\u3002":     ok("ab.de."),
		"a..b":                  nil,
		"ü..b":                  nil,
		strings.Repeat("a", 64): nil,
		"xn--ü":                 nil,
		"\u05d0a":               nil,
		"a\u200eü":              nil,
		"\xff":                  nil,
	} {
		check(t, in, want)
	}
}

func digest(form string) string {
	h := sha256.New()
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xD800 && r < 0xE000 {
			continue
		}
		out, err := Encode(fmt.Sprintf(form, string(r)))
		if err != nil {
			out = "!"
		}
		h.Write([]byte(out + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestEveryCodePointMatchesPython encodes every code point in the contexts
// the Python release was asked about and compares one digest per context
// with Python's.
func TestEveryCodePointMatchesPython(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("exhaustive")
	}
	t.Parallel()
	raw, err := os.ReadFile("testdata/python_digests.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if want["unicode"] != unicodeVersion {
		t.Fatalf("digests of Unicode %s, tables of %s", want["unicode"], unicodeVersion)
	}
	for name, form := range map[string]string{
		"alone": "%s", "after_a": "a%s", "before_mark": "%s\u0301", "in_rtl": "\u05d0%s\u05d0", "label": "%s.example",
	} {
		if got := digest(form); got != want[name] {
			t.Errorf("%s: digest %s, Python %s", name, got, want[name])
		}
	}
}

func FuzzEncode(f *testing.F) {
	for _, s := range []string{"bücher.de", "a..b", "\u05d0\u05d1", "\ufb01.example", "\u1100\u1161\u11a8", "xn--a", "a\u0301\u0323"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, err := Encode(s)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if !isASCII(out) {
			t.Fatalf("%+q encoded to non-ASCII %q", s, out)
		}
		for i, label := range strings.Split(out, ".") {
			if len(label) >= maxLabel || label == "" && i < strings.Count(out, ".") {
				t.Fatalf("%+q encoded to an invalid label in %q", s, out)
			}
		}
	})
}
