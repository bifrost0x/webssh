package hosts

import (
	"fmt"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/store"
)

// storedStores reads the stores of owner as they are on disk.
func storedStores(t *testing.T, s *Service, owner int64) stores {
	t.Helper()
	var all stores
	if err := s.DB.Read(t.Context(), func(tx *store.Tx) error {
		var err error
		all, err = loadStores(t.Context(), tx, owner)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

func keyExchangeRecords(all stores) int {
	n := 0
	for _, r := range all[profileKind.key] {
		if r.has(keyExchangeField) {
			n++
		}
	}
	return n
}

// manyHosts is the golden user with n more saved hosts, each with a key
// exchange record when recorded. Enough hosts make the records larger
// than the indentation the user's limit check allows for.
func manyHosts(t *testing.T, n int, recorded bool) (*Service, []string, []Login) {
	t.Helper()
	s := seeded(t, Legacy{})
	var ids []string
	var logins []Login
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	for i := range n {
		id, login := saveHost(t, s, oracleUser, fmt.Sprintf("Host %02d", i), fmt.Sprintf("h%02d.example", i))
		ids, logins = append(ids, id), append(logins, login)
		if !recorded {
			continue
		}
		kx := KeyExchange{Method: "curve25519-sha256", ServerVersion: classicVersion, CheckedAt: at}
		if changed, err := s.RecordKeyExchange(t.Context(), oracleUser, id, login, kx); err != nil || !changed {
			t.Fatalf("record %s: %v %v", id, changed, err)
		}
	}
	return s, ids, logins
}

func plainHost(name string) protocol.HostsProfileSave {
	return protocol.HostsProfileSave{Name: v(`"` + name + `"`), Host: v(`"new.example"`), Username: v(`"u"`), AuthType: v(`"password"`)}
}

// A key exchange record never takes room from the user: a save that fits
// the limit without the records also succeeds with them, and the records
// are dropped so that the stored data keeps the limit, which the previous
// release checks with them.
func TestKeyExchangeRecordsNeverBlockAUserWrite(t *testing.T) {
	const hosts = 60
	// The size the hosts take after the save, without records.
	plain, _, _ := manyHosts(t, hosts, false)
	if _, err := plain.SaveProfile(t.Context(), oracleUser, plainHost("New")); err != nil {
		t.Fatal(err)
	}
	limit := documentSize(profileKind, storedStores(t, plain, oracleUser)[profileKind.key], false)

	s, ids, logins := manyHosts(t, hosts, true)
	all := storedStores(t, s, oracleUser)
	if keyExchangeRecords(all) != hosts {
		t.Fatalf("records: %d", keyExchangeRecords(all))
	}
	s.Limits.StoreMaxBytes = limit
	if _, err := s.SaveProfile(t.Context(), oracleUser, plainHost("New")); err != nil {
		t.Fatalf("a save that fits without the records was refused: %v", err)
	}
	all = storedStores(t, s, oracleUser)
	if keyExchangeRecords(all) != 0 || documentSize(profileKind, all[profileKind.key], false) > limit {
		t.Fatalf("records %d, size %d of %d", keyExchangeRecords(all), documentSize(profileKind, all[profileKind.key], false), limit)
	}

	// A new record is stored only where it fits; the refusal is a quota
	// error, which the recorder logs at debug level, and changes nothing.
	kx := KeyExchange{Method: "curve25519-sha256", ServerVersion: classicVersion, CheckedAt: time.Now()}
	if changed, err := s.RecordKeyExchange(t.Context(), oracleUser, ids[0], logins[0], kx); changed || !isQuota(err) {
		t.Fatalf("record without room: %v %v", changed, err)
	}
	if got := storedStores(t, s, oracleUser); keyExchangeRecords(got) != 0 || len(got[profileKind.key]) != len(all[profileKind.key]) {
		t.Fatal("a refused record changed the store")
	}
	// With room it is stored again.
	s.Limits.StoreMaxBytes = DefaultLimits.StoreMaxBytes
	if changed, err := s.RecordKeyExchange(t.Context(), oracleUser, ids[0], logins[0], kx); !changed || err != nil {
		t.Fatalf("record with room: %v %v", changed, err)
	}
}

// A jump host write that exceeds the combined limit only because of the
// records of saved hosts drops those records.
func TestKeyExchangeRecordsAreDroppedForAJumpHost(t *testing.T) {
	const hosts = 60
	jump := protocol.HostsJumpSave{Name: v(`"Bastion"`), Host: v(`"bastion.example"`), Username: v(`"u"`), AuthType: v(`"password"`)}
	plain, _, _ := manyHosts(t, hosts, false)
	if _, err := plain.SaveJumpHost(t.Context(), oracleUser, jump); err != nil {
		t.Fatal(err)
	}
	after := storedStores(t, plain, oracleUser)
	// The user's check measures the other stores indented.
	limit := documentSize(jumpKind, after[jumpKind.key], false) +
		documentSize(profileKind, after[profileKind.key], true) + documentSize(socksKind, after[socksKind.key], true)

	s, _, _ := manyHosts(t, hosts, true)
	s.Limits.ConfigMaxBytes = limit
	if withinStoredLimits(s.Limits, jumpKind, storedStores(t, s, oracleUser), after[jumpKind.key]) {
		t.Fatal("the records do not exceed the limit; add hosts")
	}
	if _, err := s.SaveJumpHost(t.Context(), oracleUser, jump); err != nil {
		t.Fatalf("a jump host that fits without the records was refused: %v", err)
	}
	all := storedStores(t, s, oracleUser)
	if len(all[jumpKind.key]) != len(after[jumpKind.key]) || keyExchangeRecords(all) != 0 || len(all[profileKind.key]) != len(after[profileKind.key]) {
		t.Fatalf("jump hosts %d, records %d, hosts %d", len(all[jumpKind.key]), keyExchangeRecords(all), len(all[profileKind.key]))
	}
	if !withinStoredLimits(s.Limits, jumpKind, all, all[jumpKind.key]) {
		t.Fatal("the stored data exceeds the combined limit")
	}
}

// When a new record does not fit, the host keeps no record rather than an
// outdated one: a downgrade must not stay hidden in the report.
func TestKeyExchangeWithoutRoomRemovesTheOutdatedRecord(t *testing.T) {
	s := seeded(t, Legacy{})
	id, login := saveHost(t, s, oracleUser, "Web", "web.example")
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	pq := KeyExchange{Method: "mlkem768x25519-sha256", PostQuantum: true, ServerVersion: classicVersion, CheckedAt: at}
	if changed, err := s.RecordKeyExchange(t.Context(), oracleUser, id, login, pq); !changed || err != nil {
		t.Fatalf("record: %v %v", changed, err)
	}
	before := storedStores(t, s, oracleUser)
	s.Limits.StoreMaxBytes = documentSize(profileKind, before[profileKind.key], false) - 50

	classical := KeyExchange{Method: "curve25519-sha256", ServerVersion: classicVersion, CheckedAt: at.Add(time.Minute)}
	if changed, err := s.RecordKeyExchange(t.Context(), oracleUser, id, login, classical); changed || !isQuota(err) {
		t.Fatalf("record without room: %v %v", changed, err)
	}
	if got, ok := storedKeyExchange(t, s, oracleUser, id); ok {
		t.Fatalf("outdated record kept: %+v", got)
	}
	after := storedStores(t, s, oracleUser)
	if len(after[profileKind.key]) != len(before[profileKind.key]) {
		t.Fatal("the host itself changed")
	}
	// Without a record, a refusal changes nothing.
	if changed, err := s.RecordKeyExchange(t.Context(), oracleUser, id, login, classical); changed || !isQuota(err) {
		t.Fatalf("second record without room: %v %v", changed, err)
	}
}
