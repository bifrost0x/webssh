package hosts

import (
	"context"
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// The key exchange record of a saved host is kept by WebSSH, not entered
// by its user, so it never takes room the user could use: the limits of a
// user's write are checked without it. The stored data still keeps the
// limits with it, because an earlier release checks them on its own count:
// a user's write that would exceed them drops the records, and a new
// record is stored only where it fits.

// withoutKeyExchange returns records without their key exchange records,
// and whether it removed any. records itself is not changed.
func withoutKeyExchange(records []record) ([]record, bool) {
	out, removed := records, false
	for i := range records {
		if !records[i].has(keyExchangeField) {
			continue
		}
		if !removed {
			out, removed = slices.Clone(records), true
		}
		r := records[i].clone()
		r.del(keyExchangeField)
		out[i] = r
	}
	return out, removed
}

// withUserData is all without the key exchange records.
func withUserData(all stores) stores {
	out := make(stores, len(all))
	for key, records := range all {
		if key == profileKind.key {
			records, _ = withoutKeyExchange(records)
		}
		out[key] = records
	}
	return out
}

// withinStoredLimits reports whether the stores, with next as the records
// of k, keep the byte limits as they are stored, key exchange records
// included. Like checkGrowth it accepts the compact form.
func withinStoredLimits(l Limits, k kind, all stores, next []record) bool {
	for _, indent := range []bool{true, false} {
		total, fits := 0, true
		for _, other := range allKinds {
			records := all[other.key]
			if other.key == k.key {
				records = next
			}
			size := documentSize(other, records, indent)
			fits = fits && size <= l.StoreMaxBytes
			total += size
		}
		if fits && total <= l.ConfigMaxBytes {
			return true
		}
	}
	return false
}

// writeStore checks a user's write of next as the records of k and stores
// it. Where the stored data would exceed a byte limit only because of key
// exchange records, the records are dropped; trimmed reports that next
// lost them.
func (s *Service) writeStore(ctx context.Context, tx *store.Tx, owner int64, k kind, all stores, next []record) (stored []record, trimmed bool, err error) {
	if err := checkGrowth(s.Limits, k, all, next); err != nil {
		return nil, false, err
	}
	if !withinStoredLimits(s.Limits, k, all, next) {
		if k.key == profileKind.key {
			next, trimmed = withoutKeyExchange(next)
		} else if profiles, removed := withoutKeyExchange(all[profileKind.key]); removed {
			if err := replace(ctx, tx, profileTable, owner, profiles); err != nil {
				return nil, false, err
			}
		}
	}
	return next, trimmed, replace(ctx, tx, k.table, owner, next)
}
