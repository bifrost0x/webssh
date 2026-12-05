package smb

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// A page shorter than asked for is the last one: the page shows no "Load
// more" for a folder that has nothing more to load. A folder of exactly
// one page may still end with an empty page.
func TestLabShortPageIsTheLast(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			ctx := t.Context()
			b := connectLab(t, tg, nil)
			dir := labDir(t, b)
			writeFile(t, b, dir+"/only.txt", "x", files.WriteOptions{Exclusive: true})
			for _, n := range []int{1, 2, 100} {
				l, err := b.OpenListing(ctx, dir)
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for range 4 {
					page, more, err := l.Next(ctx, n)
					if err != nil {
						t.Fatal(err)
					}
					for _, e := range page {
						got = append(got, e.Name)
					}
					if !more {
						break
					}
					if n == 100 {
						t.Errorf("a page of %d of 100 entries announces more", len(page))
					}
				}
				l.Close()
				if len(got) != 1 || got[0] != "only.txt" {
					t.Errorf("page size %d: listed %q", n, got)
				}
			}
		})
	}
}
