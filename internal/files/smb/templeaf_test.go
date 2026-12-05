package smb

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/files"
)

// Every file name the share takes must get its temporary and recovery
// siblings: a sibling longer than one component (255 characters) or the
// whole path (4096) made uploads and editor saves of such files fail with
// "The path is invalid." although the name itself is valid.
func TestTempNamesFitEveryValidTarget(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("/"+strings.Repeat("p", 99), 39) // 3900 characters
	for _, target := range []string{
		"/dir/" + strings.Repeat("a", 200), "/dir/" + strings.Repeat("a", 213), "/dir/" + strings.Repeat("a", 255),
		"/dir/" + strings.Repeat("ä", 255), "/short.txt", deep + "/" + strings.Repeat("n", 150),
	} {
		parts, err := splitPath(target)
		if err != nil {
			t.Fatalf("target %d characters rejected: %v", utf8.RuneCountInString(target), err)
		}
		names, err := newTempNames(parts)
		if err != nil {
			t.Fatal(err)
		}
		tmp, rec := names.leaf("write", ".tmp"), names.leaf("recovery", ".bak")
		for _, leaf := range []string{tmp, rec} {
			if _, err := sibling(parts, leaf); err != nil {
				t.Errorf("%d characters: no sibling %q: %v", utf8.RuneCountInString(target), leaf, err)
			}
		}
		if !files.IsTempName(tmp) || files.IsTempName(rec) {
			t.Errorf("leftover rule: %q %v, %q %v", tmp, files.IsTempName(tmp), rec, files.IsTempName(rec))
		}
		if strings.TrimSuffix(tmp, ".webssh-write-"+names.token+".tmp") != strings.TrimSuffix(rec, ".webssh-recovery-"+names.token+".bak") {
			t.Errorf("one write, two prefixes: %q %q", tmp, rec)
		}
	}
	// A name that fits keeps its full form.
	parts, _ := splitPath("/dir/report.xlsx")
	names, _ := newTempNames(parts)
	if got := names.leaf("recovery", ".bak"); got != ".report.xlsx.webssh-recovery-"+names.token+".bak" {
		t.Fatalf("short name: %q", got)
	}
}
