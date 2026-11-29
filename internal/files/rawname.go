package files

import (
	"strings"
	"unicode/utf8"
)

// Names and paths on an SFTP server are bytes; the page and the JSON
// protocol carry valid UTF-8 only. EscapeRaw and UnescapeRaw map between
// the two without loss, as surrogateescape (PEP 383) does in Python, but
// inside valid UTF-8: every byte that is not part of a valid sequence
// becomes one code point of escapeBase+byte (U+10FD80 to U+10FDFF, private
// use, plane 16). A name that itself contains such a code point has each
// of its bytes escaped as well, so every escaped string decodes to exactly
// the bytes it came from and two different names never share a form.
//
// Valid UTF-8 without code points of that range passes unchanged.
const escapeBase = 0x10fd00

// The first two bytes of every code point of the escape range
// (U+10FD80..U+10FDBF are F4 8F B6 xx, U+10FDC0..U+10FDFF are F4 8F B7 xx).
const escapeLead = 0xf4

func isEscape(r rune) bool { return r >= escapeBase+0x80 && r <= escapeBase+0xff }

// EscapeRaw turns raw bytes from a server into a valid UTF-8 string.
func EscapeRaw(raw string) string {
	if utf8.ValidString(raw) && strings.IndexByte(raw, escapeLead) < 0 {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw) + 8)
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if (r == utf8.RuneError && size == 1) || isEscape(r) {
			for _, c := range []byte(raw[i : i+size]) {
				b.WriteRune(escapeBase + rune(c))
			}
		} else {
			b.WriteString(raw[i : i+size])
		}
		i += size
	}
	return b.String()
}

// UnescapeRaw is the inverse of EscapeRaw: the bytes a path the page sent
// stands for on the server.
func UnescapeRaw(s string) string {
	if strings.IndexByte(s, escapeLead) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if isEscape(r) {
			b.WriteByte(byte(r - escapeBase)) // #nosec G115 -- isEscape bounds r - escapeBase to 0x80..0xff
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
