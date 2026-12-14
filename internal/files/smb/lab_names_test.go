package smb

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// A name the share does not accept (a colon, a wildcard, a reserved
// device name) says so in its reason instead of failing without one.
func TestLabRefusedNameCarriesTheReason(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			ctx := t.Context()
			b := connectLab(t, tg, nil)
			dir := labDir(t, b)
			for _, name := range []string{"a:b", "a*b", "a?b", "a|b"} {
				_, err := b.Write(ctx, dir+"/"+name, strings.NewReader("x"), files.WriteOptions{Exclusive: true, Size: 1})
				if err == nil {
					t.Fatalf("%s: the share took the name", name)
				}
				if files.ReasonOf(err) != files.ReasonNameRefused {
					t.Errorf("%s: %v (diagnostic %+v)", name, err, DiagnosticOf(err))
				}
			}
		})
	}
}

// A rename that only changes the case of a name works on the share; the
// file keeps its content under the new spelling.
func TestLabCaseOnlyRename(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			ctx := t.Context()
			b := connectLab(t, tg, nil)
			dir := labDir(t, b)
			writeFile(t, b, dir+"/Report.txt", "kept\n", files.WriteOptions{Exclusive: true})
			if err := b.Rename(ctx, dir+"/Report.txt", dir+"/report.txt"); err != nil {
				t.Fatalf("rename: %v", err)
			}
			if got := names(t, b, dir); len(got) != 1 || got[0] != "report.txt" {
				t.Fatalf("entries %v", got)
			}
			if got := readFile(t, b, dir+"/report.txt"); got != "kept\n" {
				t.Fatalf("content %q", got)
			}
		})
	}
}
