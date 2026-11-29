package files

import (
	"testing"
	"unicode/utf8"
)

func TestEscapeRawRoundTripsEveryName(t *testing.T) {
	cases := []string{
		"plain", "café", "", "bad\xffutf8", "\x80", "a\xc3", "\xed\xa0\x80",
		"�", "x\xef\xbf\xbdy",
		// Names that already contain a code point of the escape range.
		"\U0010FD80", "\U0010FDFF", "lit\U0010FDFFend\xff",
		// Code points next to the range stay as they are.
		"\U0010FD7F\U0010FE00",
	}
	seen := map[string]string{}
	for _, raw := range cases {
		got := EscapeRaw(raw)
		if !utf8.ValidString(got) {
			t.Fatalf("EscapeRaw(%q) = %q is not valid UTF-8", raw, got)
		}
		if back := UnescapeRaw(got); back != raw {
			t.Fatalf("UnescapeRaw(EscapeRaw(%q)) = %q", raw, back)
		}
		if other, dup := seen[got]; dup {
			t.Fatalf("%q and %q share the form %q", raw, other, got)
		}
		seen[got] = raw
	}
	if EscapeRaw("café/x") != "café/x" || EscapeRaw("\U0010FD7F") != "\U0010FD7F" {
		t.Fatal("valid UTF-8 outside the escape range changed")
	}
	if got := EscapeRaw("bad\xffutf8"); got != "bad\U0010FDFFutf8" {
		t.Fatalf("EscapeRaw = %q", got)
	}
}

func FuzzEscapeRaw(f *testing.F) {
	f.Add("bad\xffutf8")
	f.Add("\U0010FDFF\xf4\x8f\xb7")
	f.Fuzz(func(t *testing.T, raw string) {
		got := EscapeRaw(raw)
		if !utf8.ValidString(got) || UnescapeRaw(got) != raw {
			t.Fatalf("%q -> %q -> %q", raw, got, UnescapeRaw(got))
		}
	})
}
