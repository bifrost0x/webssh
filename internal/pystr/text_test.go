package pystr

import (
	"testing"
	"time"
	"unicode"
)

// The code points str.isspace() and str.isprintable() of the Python
// release answer differently from the plain Go predicates.
func TestTextPredicates(t *testing.T) {
	t.Parallel()
	space := map[rune]bool{
		' ': true, '\t': true, '\n': true, '\v': true, '\f': true, '\r': true,
		0x1c: true, 0x1d: true, 0x1e: true, 0x1f: true, 0x85: true, 0xa0: true,
		0x1680: true, 0x2000: true, 0x200a: true, 0x2028: true, 0x2029: true,
		0x202f: true, 0x205f: true, 0x3000: true,
		0x180e: false, 0x200b: false, 0xfeff: false, 'a': false, 0: false,
	}
	for r, want := range space {
		if IsSpace(r) != want {
			t.Errorf("IsSpace(%U) = %v", r, !want)
		}
	}
	printable := map[rune]bool{
		' ': true, 'a': true, 'é': true, '€': true, 0x1f600: true,
		0xa0: false, 0x3000: false, '\t': false, 0x7f: false, 0xad: false,
		0x2028: false, 0xe000: false, 0x378: false,
	}
	for r, want := range printable {
		if IsPrintable(r) != want {
			t.Errorf("IsPrintable(%U) = %v", r, !want)
		}
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		inZs := unicode.Is(unicode.Zs, r)
		if inZs && !IsSpace(r) {
			t.Fatalf("%U is Zs but not a space", r)
		}
	}
	if got := Strip("\x1c\u3000 a b\u0085\n"); got != "a b" {
		t.Errorf("Strip = %q", got)
	}
	if got := LStrip(" a "); got != "a " {
		t.Errorf("LStrip = %q", got)
	}
	if got := RStrip(" a "); got != " a" {
		t.Errorf("RStrip = %q", got)
	}
}

func TestIsoformat(t *testing.T) {
	t.Parallel()
	berlin := time.FixedZone("CET", 3600)
	for in, want := range map[time.Time]string{
		time.Date(2026, 12, 3, 10, 4, 5, 0, time.UTC):         "2026-12-03T10:04:05",
		time.Date(2026, 12, 3, 10, 4, 5, 999, time.UTC):       "2026-12-03T10:04:05",
		time.Date(2026, 12, 3, 10, 4, 5, 1000, time.UTC):      "2026-12-03T10:04:05.000001",
		time.Date(2026, 12, 3, 10, 4, 5, 123456789, time.UTC): "2026-12-03T10:04:05.123456",
		time.Date(2026, 12, 3, 11, 4, 5, 0, berlin):           "2026-12-03T10:04:05",
	} {
		if got := Isoformat(in); got != want {
			t.Errorf("Isoformat(%v) = %q, want %q", in, got, want)
		}
	}
	if got := IsoformatUTC(time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)); got != "2026-01-02T03:04:05.000006+00:00" {
		t.Errorf("IsoformatUTC = %q", got)
	}
}
