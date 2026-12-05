package smb

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// A file name the share takes can be uploaded, replaced and saved with the
// recoverable swap: the temporary and recovery siblings shorten the name
// instead of failing with "The path is invalid.". The lab's Samba takes
// names up to a little over 210 characters; a folder of the same length
// proves the share takes the name.
func TestLabLongNameWrites(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			ctx := t.Context()
			b := connectLab(t, tg, nil)
			dir := labDir(t, b)
			if err := b.Mkdir(ctx, dir+"/"+strings.Repeat("d", 213)); err != nil {
				t.Fatalf("the share refuses the name length itself: %v", err)
			}
			p := dir + "/" + strings.Repeat("n", 213)
			writeFile(t, b, p, "one\n", files.WriteOptions{Exclusive: true})
			writeFile(t, b, p, "two\n", files.WriteOptions{})
			res, err := b.Write(ctx, p, strings.NewReader("three\n"), files.WriteOptions{Strategy: files.StrategyRecoverableSwap,
				ExpectedRevision: revisionOf("two\n"), Size: 6})
			if err != nil || res.Revision != revisionOf("three\n") {
				t.Fatalf("recoverable swap: %+v %v", res, err)
			}
			if got := readFile(t, b, p); got != "three\n" {
				t.Fatalf("content %q", got)
			}
		})
	}
}
