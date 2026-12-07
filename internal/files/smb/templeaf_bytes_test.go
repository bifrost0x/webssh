package smb

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Samba on Linux counts a name in UTF-8 bytes, Windows in UTF-16 units,
// which are never more: the siblings of a name in any script fit both.
func TestTempLeafFitsInBytes(t *testing.T) {
	for _, name := range []string{strings.Repeat("\U0001F600", 110), strings.Repeat("文", 85), strings.Repeat("ä", 127), strings.Repeat("a", 255)} {
		names, err := newTempNames([]string{"dir", name})
		if err != nil {
			t.Fatal(err)
		}
		for _, leaf := range []string{names.leaf("write", ".tmp"), names.leaf("recovery", ".bak")} {
			if len(leaf) > maxComponent || !utf8.ValidString(leaf) {
				t.Errorf("sibling of %d bytes, at most %d: %q", len(leaf), maxComponent, leaf)
			}
		}
	}
	names, err := newTempNames([]string{"dir", "Grüße.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if leaf := names.leaf("write", ".tmp"); !strings.HasPrefix(leaf, ".Grüße.txt.webssh-write-") {
		t.Errorf("short name cut: %q", leaf)
	}
}
