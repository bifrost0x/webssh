// Package pystr reproduces the text rules of the Python release that its
// stored data and its answers depend on: str.isspace() and str.strip(),
// str.isprintable(), datetime.isoformat() and canonicalize_hostname().
// Values Python accepted must stay accepted after the update, and values
// it refused must stay refused, so the rules match Python exactly, quirks
// included. The tests compare them with the recorded answers of the
// Python release.
package pystr

import (
	"strings"
	"unicode"
)

// IsSpace is str.isspace() for one code point: the Unicode White_Space
// characters plus the separators U+001C to U+001F, which Python counts
// because of their bidirectional class.
func IsSpace(r rune) bool {
	return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
}

// Strip is str.strip() without arguments.
func Strip(s string) string { return strings.TrimFunc(s, IsSpace) }

// LStrip is str.lstrip() without arguments.
func LStrip(s string) string { return strings.TrimLeftFunc(s, IsSpace) }

// RStrip is str.rstrip() without arguments.
func RStrip(s string) string { return strings.TrimRightFunc(s, IsSpace) }

// IsPrintable is str.isprintable() for one code point: letters, marks,
// numbers, punctuation, symbols and the ASCII space. Python refuses the
// categories Cc, Cf, Cs, Co, Cn, Zl, Zp and Zs except the space, which is
// the same set.
func IsPrintable(r rune) bool { return unicode.IsPrint(r) }
