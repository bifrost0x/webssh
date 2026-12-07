package transfer

import (
	"context"
	"path"
	"slices"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// overlapLocal is overlap for two local sources, whose directories may
// nest or be one. Their paths are relative to different roots, so the
// directories are compared by identity. Where one directory is mounted
// twice (two container volumes), a source folder that holds the root of
// the other source further down is not recognised: the way up from that
// root leads through its own mount.
func (c *copier) overlapLocal(ctx context.Context, src pin, to string) error {
	from, okA := c.src.(files.Lineage)
	dest, okB := c.dst.(files.Lineage)
	if !okA || !okB {
		return nil
	}
	parent, err := dest.Lineage(ctx, path.Dir(to))
	switch {
	case fault.Is(err, fault.FileNotFound):
		return nil // nothing can be written below a missing folder
	case err != nil:
		return err
	}
	above, err := from.Lineage(ctx, src.real)
	if err != nil {
		return err
	}
	if slices.Contains(parent, above[0]) {
		return errOverlap
	}
	e, err := c.dst.Stat(ctx, to, false)
	switch {
	case fault.Is(err, fault.FileNotFound):
		return nil
	case err != nil:
		return err
	case !e.IsDir:
		return nil // directory refuses it
	}
	target, err := dest.Lineage(ctx, to)
	if err != nil {
		return err
	}
	if slices.Contains(above, target[0]) {
		return errOverlap
	}
	return nil
}
