package pystr

import (
	"testing"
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
