package transfer

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// A server can declare any size. Sizes whose sum overflows int64 must not
// pass the byte limit.
func TestBudgetDeclareRefusesOverflowingSizes(t *testing.T) {
	b := &budget{maxBytes: 100, used: 10}
	var over *overBudget
	if err := b.declare(math.MaxInt64); !errors.As(err, &over) || over.need != math.MaxInt64 {
		t.Fatalf("declare(MaxInt64) = %v", err)
	}
	if err := b.declare(90); err != nil {
		t.Fatalf("declare up to the limit: %v", err)
	}
	if err := b.declare(91); !errors.As(err, &over) || over.need != 101 {
		t.Fatalf("declare past the limit: %v", err)
	}
}

type walkOnly struct {
	files.Backend
	entries []files.Entry
}

func (w walkOnly) Walk(_ context.Context, _ string, _ files.Budget, fn func(files.Entry) error) error {
	for _, e := range w.entries {
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

func TestBudgetTreeRefusesOverflowingSizes(t *testing.T) {
	b := &budget{maxBytes: math.MaxInt64, maxMembers: 10, maxDepth: 4, used: 1}
	src := walkOnly{entries: []files.Entry{
		{Path: "/d"},
		{Path: "/d/a", Size: math.MaxInt64 - 1},
		{Path: "/d/b", Size: math.MaxInt64 - 1},
	}}
	var over *overBudget
	if _, err := b.tree(t.Context(), src, "/d"); !errors.As(err, &over) {
		t.Fatalf("tree with an overflowing sum = %v", err)
	}
	src.entries = []files.Entry{{Path: "/d"}, {Path: "/d/a", Size: -1}}
	if _, err := b.tree(t.Context(), src, "/d"); !errors.Is(err, errLimit) {
		t.Fatalf("negative size = %v", err)
	}
}

// A pipe, socket or device fails the walk before anything is sent or
// written; an entry without type bits (an SFTP server that sends no
// permissions) is still a file.
func TestBudgetTreeRefusesSpecialFiles(t *testing.T) {
	b := &budget{maxBytes: 100, maxMembers: 10, maxDepth: 4}
	for _, mode := range []uint32{0o010644, 0o020600, 0o060600, 0o140755} {
		src := walkOnly{entries: []files.Entry{{Path: "/d"}, {Path: "/d/a", Mode: 0o100644}, {Path: "/d/run/x", Mode: mode}}}
		var se *specialError
		if _, err := b.tree(t.Context(), src, "/d"); !errors.As(err, &se) || se.rel != "run/x" || !errors.Is(err, errSpecial) {
			t.Fatalf("mode %o: %v", mode, err)
		}
	}
	src := walkOnly{entries: []files.Entry{{Path: "/d"}, {Path: "/d/a", Size: 3}}}
	if got, err := b.tree(t.Context(), src, "/d"); err != nil || len(got) != 1 {
		t.Fatalf("mode 0: %v %v", got, err)
	}
}

// A backslash becomes "_" in the archive; a name that then equals a
// sibling's gets a number before its extension, and entries below a
// renamed folder follow it. Names without a backslash keep their name.
func TestArchiveNamesStayUnique(t *testing.T) {
	entries := []files.Entry{
		{Path: "/srv/d/a_b.txt"},
		{Path: `/srv/d/a\b.txt`},
		{Path: "/srv/d/x_y", IsDir: true},
		{Path: `/srv/d/x\y`, IsDir: true},
		{Path: `/srv/d/x\y/f`},
		{Path: `/srv/d/.a\b`},
		{Path: "/srv/d/.a_b"},
	}
	got := archiveNames("/srv/d", "d", entries)
	want := map[string]string{
		"/srv/d/a_b.txt": "d/a_b.txt", `/srv/d/a\b.txt`: "d/a_b (2).txt",
		"/srv/d/x_y": "d/x_y", `/srv/d/x\y`: "d/x_y (2)", `/srv/d/x\y/f`: "d/x_y (2)/f",
		`/srv/d/.a\b`: "d/.a_b (2)", "/srv/d/.a_b": "d/.a_b",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %q, want %q", p, got[p], w)
		}
	}
	if got := archiveNames("/", "download", []files.Entry{{Path: `/a\b`}}); got[`/a\b`] != "download/a_b" {
		t.Errorf("root folder: %q", got[`/a\b`])
	}
}
