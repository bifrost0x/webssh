package hosts

import (
	"context"
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// keptFields are the members of a saved host that WebSSH keeps and its
// user never entered: the key exchange of the last connection, the machines
// of a Proxmox node and the network cards of a host. They never take room the user could use: the
// limits of a user's write are checked without them. The stored data still
// keeps the limits with them, because an earlier release checks them on its
// own count: a user's write that would exceed them drops these members, and
// a new value is stored only where it fits.
var keptFields = []string{keyExchangeField, guestsField, macsField}

func (r *record) delKept() {
	for _, field := range keptFields {
		r.del(field)
	}
}

// withoutKept returns records without their keptFields, and whether it
// removed any. records itself is not changed.
func withoutKept(records []record) ([]record, bool) {
	out, removed := records, false
	for i := range records {
		if !slices.ContainsFunc(keptFields, records[i].has) {
			continue
		}
		if !removed {
			out, removed = slices.Clone(records), true
		}
		r := records[i].clone()
		r.delKept()
		out[i] = r
	}
	return out, removed
}

// withUserData is all without the keptFields.
func withUserData(all stores) stores {
	out := make(stores, len(all))
	for key, records := range all {
		if key == profileKind.key {
			records, _ = withoutKept(records)
		}
		out[key] = records
	}
	return out
}

// withinStoredLimits reports whether the stores, with next as the records
// of k and the keptFields included, keep the byte limits as an
// earlier release counts them: every store passes the size check of
// checkGrowth for a write of itself, its own size compact or indented and
// the other stores indented, without the allowance for writes that do not
// grow.
func withinStoredLimits(l Limits, k kind, all stores, next []record) bool {
	current := make(stores, len(allKinds))
	indented := map[string]int{}
	total := 0
	for _, kind := range allKinds {
		current[kind.key] = all[kind.key]
		if kind.key == k.key {
			current[kind.key] = next
		}
		indented[kind.key] = documentSize(kind, current[kind.key], true)
		total += indented[kind.key]
	}
	for _, kind := range allKinds {
		others := total - indented[kind.key]
		fits := false
		for _, indent := range []bool{true, false} {
			size := documentSize(kind, current[kind.key], indent)
			if size <= l.StoreMaxBytes && size+others <= l.ConfigMaxBytes {
				fits = true
				break
			}
		}
		if !fits {
			return false
		}
	}
	return true
}

// writeStore checks a user's write of next as the records of k and stores
// it. Where the stored data would exceed a byte limit only because of the
// keptFields, they are dropped; trimmed reports that next lost them.
func (s *Service) writeStore(ctx context.Context, tx *store.Tx, owner int64, k kind, all stores, next []record) (stored []record, trimmed bool, err error) {
	if err := checkGrowth(s.Limits, k, all, next); err != nil {
		return nil, false, err
	}
	if !withinStoredLimits(s.Limits, k, all, next) {
		if k.key == profileKind.key {
			next, trimmed = withoutKept(next)
		} else if profiles, removed := withoutKept(all[profileKind.key]); removed {
			if err := replace(ctx, tx, profileTable, owner, profiles); err != nil {
				return nil, false, err
			}
		}
	}
	return next, trimmed, replace(ctx, tx, k.table, owner, next)
}
