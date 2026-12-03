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
